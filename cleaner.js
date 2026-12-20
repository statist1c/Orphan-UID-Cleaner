'use strict';

const fs = require('fs');
const path = require('path');
const child = require('child_process');
const root = '/var/opt/public/oap';
const manager = path.join(root, 'oap_12201');
const interval = 15 * 60 * 1000;

function readJson(file) {
    return JSON.parse(fs.readFileSync(file, 'utf8'));
}

function inventory() {
    const registryDir = path.join(manager, 'data/apps');
    const registry = new Map();
    const references = new Set();
    fs.readdirSync(registryDir).filter(file => file.endsWith('.json')).forEach(file => {
        const uid = Number(readJson(path.join(registryDir, file)).userId);
        if (!Number.isSafeInteger(uid) || uid <= 0) throw new Error('Invalid registry UID');
        registry.set(file.slice(0, -5), uid);
        references.add(uid);
    });
    const quota = child.execFileSync('/usr/sbin/repquota', ['/var/opt'], { encoding: 'utf8', timeout: 15000 });
    if (!/Block limits/.test(quota)) throw new Error('Unknown quota report format');
    const held = new Set();
    quota.split('\n').forEach(line => {
        const match = /^\s*#(\d+)\s/.exec(line);
        if (match) held.add(Number(match[1]));
    });
    const range = readJson('/usr/lib/oap-mainapp/config/base.json').usableUidsAndGids;
    const min = Number(range.min), max = Number(range.max);
    if (!Number.isSafeInteger(min) || !Number.isSafeInteger(max) ||
        min < 1 || max > 65535 || min > max) throw new Error('Invalid app UID range');
    const reserved = new Set();
    fs.readFileSync(path.join(manager, 'security/uids.txt'), 'utf8').split('\n').forEach(line => {
        const match = /^(\d+)\s*=/.exec(line);
        if (match) reserved.add(Number(match[1]));
    });
    const rows = [], slots = [];
    for (let uid = min; uid <= max; uid++) {
        const home = path.join(root, 'oap_' + uid);
        const slot = {uid, quotaPresent:held.has(uid), homePresent:false, state: references.has(uid) ? 'registered' :
            held.has(uid) || reserved.has(uid) ? 'held' : 'free'};
        slots.push(slot);
        try {
            const stat = fs.lstatSync(home);
            slot.homePresent = true;
            if (slot.state === 'free') slot.state = 'held';
            if (!stat.isDirectory() || fs.realpathSync(home) !== home) continue;
            const source = path.join(home, 'source');
            const file = path.join(source, 'package.json');
            if (fs.realpathSync(file) !== file || !fs.lstatSync(file).isFile()) continue;
            const pkg = readJson(file);
            if (typeof pkg.name === 'string' && pkg.name) slot.name = pkg.name;
            slot.version = typeof pkg.version === 'string' ? pkg.version : null;
            slot.mtime = stat.mtime.getTime();
            rows.push({ uid, name: pkg.name, version: pkg.version, native: pkg.mguLocalOnly !== true,
                mtime: stat.mtime.getTime(), registered: references.has(uid), held: held.has(uid) });
        } catch (error) {
            if (error.code !== 'ENOENT') throw error;
        }
    }
    return { registry, rows, slots };
}

function cleanupPlans(snapshot, minimum) {
    minimum = minimum || 5;
    const homes = new Map(snapshot.rows.map(row => [row.uid, row]));
    const groups = new Map();
    snapshot.rows.forEach(row => {
        if (!row.native || row.registered || !row.held || !Number.isFinite(row.mtime)) return;
        const activeUid = snapshot.registry.get(row.name);
        const active = homes.get(activeUid);
        if (!active || !active.native || !active.registered || active.name !== row.name) return;
        if (!groups.has(row.name)) groups.set(row.name, []);
        groups.get(row.name).push(row);
    });
    return Array.from(groups.entries()).filter(entry => entry[1].length >= minimum).map(entry => {
        const name = entry[0];
        const rows = entry[1].sort((a, b) => b.mtime - a.mtime || b.uid - a.uid);
        return { name, activeUid: snapshot.registry.get(name), keep: rows[0], review: rows.slice(1).reverse() };
    });
}

function summarize(snapshot, released, pending, skips, previous) {
    const totals = {free:0, held:0, registered:0};
    const groups = new Map();
    const group = name => {
        if (!groups.has(name)) groups.set(name, {app:name, orphaned:[], released:[]});
        return groups.get(name);
    };
    snapshot.slots.forEach(slot => {
        totals[slot.state]++;
        if (slot.state === 'held') group(slot.name || null).orphaned.push(slot.uid);
    });
    if (pending) {
        const queued = new Map();
        const slots = new Map(snapshot.slots.map(slot => [slot.uid,slot]));
        const earlier = new Map();
        if (previous && Array.isArray(previous.apps)) {
            previous.apps.forEach(group => (group.statuses || []).forEach(row =>
                earlier.set(row.uid, {app:group.app,row})));
        }
        const keep = new Set();
        const threshold = new Set();
        cleanupPlans(snapshot,2).forEach(plan => {
            keep.add(plan.keep.uid);
            if (plan.review.length < 4) plan.review.forEach(row => threshold.add(row.uid));
        });
        pending.forEach(plan => plan.review.forEach(row => queued.set(row.uid,row)));
        groups.forEach(item => {
            const activeUid = snapshot.registry && snapshot.registry.get(item.app);
            item.registeredUid = activeUid || null;
            item.registeredVersion = (slots.get(activeUid) || {}).version || null;
            item.ready = 0;
            item.deferred = 0;
            item.statuses = item.orphaned.map(uid => {
                const slot = slots.get(uid), row = queued.get(uid);
                const prior = earlier.get(uid);
                const matches = prior && prior.app === item.app &&
                    Number.isFinite(slot.mtime) && prior.row.mtime === slot.mtime &&
                    prior.row.version === (slot.version || null);
                const freshReason = skips && skips.get(uid);
                const reason = freshReason || (row && row.deferred && row.deferReason) ||
                    (matches && prior.row.reason);
                const status = row ? (row.deferred ? 'deferred' : 'queued') :
                    freshReason ? 'skipped' : keep.has(uid) ? 'newest-kept' :
                    threshold.has(uid) ? 'below-threshold' : matches && prior.row.status === 'skipped' ?
                    'skipped' : 'outside-queue';
                if (status === 'queued') item.ready++;
                if (status === 'deferred') item.deferred++;
                return Object.assign({uid,status,version:slot.version || null,mtime:slot.mtime},
                    reason && ['deferred','skipped'].includes(status) ?
                        {reason,reasonFromCurrentRun:!!freshReason} : {});
            });
        });
    }
    (released || []).forEach(row => group(row.app).released.push(row.uid));
    return {totals, apps:Array.from(groups.values()).map(item =>
        Object.assign(item, {orphanedCount:item.orphaned.length, releasedCount:item.released.length}))
        .sort((a,b) => b.orphanedCount - a.orphanedCount || String(a.app).localeCompare(String(b.app)))};
}

function inspectOwnership(uid) {
    const inv = inventory();
    if (!inv.slots.some(slot => slot.uid === uid && slot.state === 'held')) {
        throw new Error('Expected a held UID in the app pool');
    }
    const paths = [];
    let visited = 0, truncated = false;
    const deadline = Date.now() + 12000;
    function walk(file, dev) {
        if (++visited > 75000 || Date.now() > deadline) { truncated = true; return; }
        const stat = fs.lstatSync(file);
        if (stat.dev !== dev) return;
        if (stat.uid === uid) paths.push(file.slice(1));
        if (stat.isDirectory()) {
            for (const name of fs.readdirSync(file)) {
                if (truncated) break;
                walk(path.join(file,name),dev);
            }
        }
    }
    const bases = [root, '/var/opt/personal'];
    bases.forEach(base => {
        if (fs.existsSync(base) && fs.realpathSync(base) === base) walk(base,fs.lstatSync(base).dev);
    });
    return {uid, found:paths.length, paths, visited, truncated};
}

function scan() {
    try {
        const plans = cleanupPlans(inventory());
        return { state: plans.length ? 'cleanup-required' : 'below-threshold', plans };
    } catch (error) {
        return { state: 'inventory-unavailable', error: error.message };
    }
}

if (require.main === module) {
    if (process.argv[2] === '--boot-cleanup') {
        const getPlans = minimum => cleanupPlans(inventory(), minimum);
        try {
            if (!process.env.INVOCATION_ID || process.getuid() !== 0) {
                throw new Error('Cleanup must start via the boot service');
            }
            const before = inventory();
            console.log(JSON.stringify(require('./boot-cleanup').run(cleanupPlans(before), () => getPlans(2),
                {before:summarize(before).totals, after:(released,pending,skips,previous) => summarize(inventory(),released,pending,skips,previous)})));
        } catch (error) {
            console.error('Cleanup stopped:', error.message);
            process.exitCode = 1;
        }
    } else if (process.argv[2] === '--inspect-owner') {
        try {
            const uid = Number(process.argv[3]);
            if (!/^\d+$/.test(process.argv[3] || '') ||
                !inventory().slots.some(slot => slot.uid === uid && slot.state === 'held')) {
                throw new Error('Expected a held UID in the app pool');
            }
            console.log(JSON.stringify(require('./boot-cleanup').inspectUnexpectedOwners(uid)));
        } catch (error) {
            console.error(error.message);
            process.exitCode = 1;
        }
    } else if (process.argv[2] === '--inspect-uid') {
        try {
            if (!/^\d+$/.test(process.argv[3] || '')) throw new Error('Expected a numeric UID');
            console.log(JSON.stringify(inspectOwnership(Number(process.argv[3]))));
        } catch (error) {
            console.error(error.message);
            process.exitCode = 1;
        }
    } else if (process.argv[2] === '--once') {
        const result = scan();
        console.log(JSON.stringify(result));
        if (result.state === 'inventory-unavailable') process.exitCode = 1;
    } else {
        let previous;
        const tick = () => {
            const current = JSON.stringify(scan());
            if (current !== previous) console.log(current);
            previous = current;
        };
        tick();
        setInterval(tick, interval);
        const diagnostics = () => Promise.resolve().then(() => require('./diagnostics').collect(inventory()))
            .catch(() => console.error('Cleaner diagnostic collection or delivery failed'));
        setTimeout(() => {
            diagnostics();
            setInterval(diagnostics,60 * 1000);
        },90000);
        setTimeout(() => {
            logOwnershipRetry(() => {
                const held = new Set(inventory().slots.filter(slot => slot.state === 'held').map(slot => slot.uid));
                return require('./boot-cleanup').retryOwnershipDiagnostics(uid => held.has(uid));
            });
        }, 60000);
    }
}

function logOwnershipRetry(retry, write = console.error) {
    let reports;
    try {
        reports = retry();
    } catch (error) {
        write(JSON.stringify({event:'ownership-diagnostic-retry-summary', status:'failed',
            reason:error.code || error.name}));
        return;
    }
    reports.forEach(report => write(JSON.stringify({event:'ownership-diagnostic-retry', report})));
    write(JSON.stringify({event:'ownership-diagnostic-retry-summary',
        status:reports.length ? 'completed' : 'no-eligible-cases', checked:reports.length}));
}

module.exports = { cleanupPlans, summarize, inspectOwnership, logOwnershipRetry };
