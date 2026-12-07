'use strict';

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { execFileSync } = require('child_process');

const storage = '/var/opt/orphan-uid-cleaner/recovery';
const root = '/var/opt/public/oap';
const quotaPath = '/var/opt';
const maxBytes = 32 * 1024 * 1024;

function command(file, args, options) {
    return execFileSync(file, args, Object.assign({ timeout: 15000, maxBuffer: maxBytes }, options));
}

function digest(data) {
    return crypto.createHash('sha256').update(data).digest('hex');
}

function sync(file) {
    const fd = fs.openSync(file, 'r');
    try { fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
}

function quota(uid) {
    const output = command('/usr/sbin/repquota', [quotaPath], { encoding: 'utf8' });
    const row = output.split('\n').find(line => new RegExp('^\\s*#' + uid + '\\s').test(line));
    if (!row) return null;
    const columns = row.trim().split(/\s+/).slice(2, 8).map(Number);
    if (columns.length !== 6 || columns.some(value => !Number.isSafeInteger(value) || value < 0)) {
        throw new Error('Unsupported quota row');
    }
    return columns;
}

function checkReferences(uid, home) {
    const controller = command('/bin/systemctl', ['show', '-p', 'ActiveState', 'oapcontroller.service'], { encoding: 'utf8' });
    if (controller.trim() !== 'ActiveState=inactive') throw new Error('OAP controller already started');
    const reserved = fs.readFileSync(path.join(root, 'oap_12201/security/uids.txt'), 'utf8');
    if (new RegExp('^' + uid + '\\s*=', 'm').test(reserved)) throw new Error('UID reserved');
    const mounts = fs.readFileSync('/proc/mounts', 'utf8').split('\n').map(line => {
        return (line.split(' ')[1] || '').replace(/\\([0-7]{3})/g, (_, octal) => String.fromCharCode(parseInt(octal, 8)));
    });
    if (mounts.some(mount => mount === home || mount.indexOf(home + '/') === 0)) throw new Error('Mounted home');
    fs.readdirSync('/proc').filter(pid => /^\d+$/.test(pid)).forEach(pid => {
        const proc = '/proc/' + pid;
        try {
            const ids = /^Uid:\s+(.*)$/m.exec(fs.readFileSync(proc + '/status', 'utf8'));
            if (ids && ids[1].trim().split(/\s+/).includes(String(uid))) throw new Error('UID in use');
            const args = fs.readFileSync(proc + '/cmdline', 'utf8');
            if (/\/oap-mainapp(?:21)?\//.test(args)) throw new Error('MainApp process found');
            const references = ['cwd', 'root', 'exe'].concat(fs.readdirSync(proc + '/fd').map(fd => 'fd/' + fd));
            references.forEach(name => {
                try {
                    const target = fs.readlinkSync(proc + '/' + name);
                    if (target === home || target.indexOf(home + '/') === 0) throw new Error('Open home reference');
                } catch (error) {
                    if (error.code !== 'ENOENT' && error.code !== 'ESRCH') throw error;
                }
            });
            if (fs.readFileSync(proc + '/maps', 'utf8').includes(home + '/')) throw new Error('Mapped home reference');
        } catch (error) {
            if (error.code !== 'ENOENT' && error.code !== 'ESRCH') throw error;
        }
    });
}

function snapshot(home, uid, owner) {
    const rows = [];
    const dev = fs.lstatSync(home).dev;
    let bytes = 0;
    function walk(file) {
        const stat = fs.lstatSync(file);
        const relative = file.slice(home.length + 1) || '.';
        if (stat.dev !== dev) throw new Error('Different filesystem at ' + relative);
        if (stat.uid !== uid && stat.uid !== owner) throw new Error('Unexpected owner UID ' + stat.uid + ' at ' + relative);
        if (!stat.isDirectory() && !stat.isFile() && !stat.isSymbolicLink()) {
            throw new Error('Unsupported file type at ' + relative);
        }
        if (!stat.isDirectory() && stat.nlink !== 1) throw new Error('Multiple hard links at ' + relative);
        if (!/^[\w./@+-]+$/.test(file)) throw new Error('Unsupported path at ' + JSON.stringify(relative));
        const link = stat.isSymbolicLink() ? fs.readlinkSync(file) : null;
        if (link !== null && !/^[\w./@+-]+$/.test(link)) {
            throw new Error('Unsupported symlink target at ' + relative);
        }
        if (stat.isFile()) {
            bytes += stat.size;
            if (bytes > maxBytes) throw new Error('Home exceeds per-boot backup budget');
        }
        rows.push({ name: file.slice(root.length + 1), uid: stat.uid, gid: stat.gid,
            mode: stat.mode, inode: stat.ino, mtime: stat.mtime.getTime(), dir: stat.isDirectory(),
            link,
            sha256: stat.isFile() ? digest(fs.readFileSync(file)) : null });
        if (rows.length > 2000) throw new Error('Home exceeds entry budget');
        if (stat.isDirectory()) fs.readdirSync(file).sort().forEach(name => walk(path.join(file, name)));
    }
    walk(home);
    return rows;
}

function retainNewest(backups) {
    return backups.slice().sort((a, b) => b.mtime - a.mtime || b.uid - a.uid ||
        b.directory.localeCompare(a.directory))[0];
}

function prune(app) {
    const backups = [];
    fs.readdirSync(storage).filter(name => /^\d+-[A-Za-z0-9]+$/.test(name)).forEach(name => {
        const directory = path.join(storage, name);
        if (!fs.lstatSync(directory).isDirectory()) return;
        try {
            const manifest = JSON.parse(fs.readFileSync(path.join(directory, 'manifest.json'), 'utf8'));
            const complete = fs.readFileSync(path.join(directory, 'released'), 'utf8');
            if (manifest.name === app && complete === manifest.archiveSha256 &&
                /^[a-f0-9]{64}$/.test(complete) && Number.isFinite(manifest.mtime)) {
                backups.push({ directory, uid: manifest.uid, mtime: manifest.mtime, sha256: complete });
            }
        } catch (error) {
            if (error.code !== 'ENOENT') throw error;
        }
    });
    if (backups.length < 2) return;
    const keep = retainNewest(backups);
    if (digest(fs.readFileSync(path.join(keep.directory, 'home.tgz'))) !== keep.sha256) {
        throw new Error('Retained backup failed checksum verification');
    }
    backups.filter(backup => backup !== keep).forEach(backup => {
        const files = fs.readdirSync(backup.directory).sort();
        if (files.join(',') !== 'home.tgz,manifest.json,released') return;
        fs.unlinkSync(path.join(backup.directory, 'released'));
        fs.unlinkSync(path.join(backup.directory, 'home.tgz'));
        fs.unlinkSync(path.join(backup.directory, 'manifest.json'));
        fs.rmdirSync(backup.directory);
    });
    sync(storage);
}

const transactionFile = path.join(storage, 'transaction.json');
const logFile = path.join(storage, 'cleanup.jsonl');

function expireLogs() {
    const cutoff = Date.now() - 30 * 24 * 60 * 60 * 1000;
    [logFile, logFile + '.previous'].forEach(file => {
        if (fs.existsSync(file) && fs.statSync(file).mtime.getTime() < cutoff) {
            fs.unlinkSync(file);
            sync(storage);
        }
    });
}

function log(event, details) {
    if (fs.existsSync(logFile) && fs.statSync(logFile).size >= 256 * 1024) {
        fs.renameSync(logFile, logFile + '.previous');
        sync(storage);
    }
    fs.appendFileSync(logFile, JSON.stringify(Object.assign({
        at: new Date().toISOString(),
        boot: fs.readFileSync('/proc/sys/kernel/random/boot_id', 'utf8').trim(),
        event
    }, details)) + '\n', { mode: 0o600 });
    sync(logFile);
}

function writeRecord(file, value) {
    const tmp = file + '.tmp';
    fs.writeFileSync(tmp, (typeof value === 'string' ? value : JSON.stringify(value)), { mode: 0o600 });
    sync(tmp);
    fs.renameSync(tmp, file);
    sync(path.dirname(file));
}

function checkSpace() {
    const lines = command('df', ['-Pk', storage], { encoding: 'utf8' }).trim().split('\n');
    const columns = lines[lines.length - 1].trim().split(/\s+/);
    const available = Number(columns[3]);
    if (lines.length < 2 || !/^\d+$/.test(columns[3] || '') ||
        available < (maxBytes + 64 * 1024 * 1024) / 1024) {
        throw new Error('Insufficient verified free space for backup and 64 MiB reserve');
    }
}

function ensureUnclaimed(uid, expected) {
    const directory = path.join(root, 'oap_12201/data/apps');
    let active = false;
    fs.readdirSync(directory).filter(name => name.endsWith('.json')).forEach(name => {
        const owner = Number(JSON.parse(fs.readFileSync(path.join(directory, name), 'utf8')).userId);
        if (!Number.isSafeInteger(owner) || owner <= 0 || owner === uid) throw new Error('UID registered or registry invalid');
        if (name === expected.name + '.json' && owner === expected.activeUid) active = true;
    });
    if (!active) throw new Error('Registered counterpart changed');
    const pkg = JSON.parse(fs.readFileSync(path.join(root, 'oap_' + expected.activeUid, 'source/package.json'), 'utf8'));
    if (pkg.name !== expected.name || pkg.mguLocalOnly === true) throw new Error('Registered counterpart changed');
}

function finishTransaction(transaction, recovering) {
    const uid = transaction.uid;
    if (!Number.isSafeInteger(uid) || !new RegExp('^' + uid + '-[A-Za-z0-9]+$').test(transaction.directory)) {
        throw new Error('Invalid recovery transaction');
    }
    const home = path.join(root, 'oap_' + uid);
    const retired = path.join(root, '.' + transaction.directory + '-retired');
    const backup = path.join(storage, transaction.directory);
    const manifest = JSON.parse(fs.readFileSync(path.join(backup, 'manifest.json'), 'utf8'));
    const hash = digest(fs.readFileSync(path.join(backup, 'home.tgz')));
    if (manifest.uid !== uid || hash !== manifest.archiveSha256) throw new Error('Recovery archive verification failed');

    checkReferences(uid, home);
    checkReferences(uid, retired);
    ensureUnclaimed(uid, manifest);
    if (fs.existsSync(home)) {
        if (!recovering || fs.existsSync(retired)) throw new Error('Original UID path is occupied');
        fs.unlinkSync(transactionFile);
        sync(storage);
        log('retry-original', { uid });
        return null;
    }
    if (fs.existsSync(retired)) {
        const owner = fs.lstatSync(path.join(root, 'oap_12201')).uid;
        const original = new Map(manifest.rows.map(row => [row.name, row]));
        const rows = snapshot(retired, uid, owner);
        rows.forEach(row => {
            row.name = path.basename(home) + row.name.slice(path.basename(retired).length);
            const saved = original.get(row.name);
            if (!saved || Object.keys(saved).some(key => !(row.dir && key === 'mtime') && saved[key] !== row[key])) {
                throw new Error('Staged files no longer match the recovery inventory');
            }
        });
        const owned = rows.filter(row => row.uid === uid).length;
        const current = quota(uid);
        const limits = [1, 2, 4, 5];
        if (current && (current[3] !== owned ||
            (!limits.every(i => current[i] === 0) && !limits.every(i => current[i] === manifest.quota[i])))) {
            throw new Error('Recovery quota does not match staged ownership');
        }
        if (!current && owned) throw new Error('Staged ownership is missing from quota');
        if (current && limits.some(i => current[i] !== 0)) {
            if (!owned) throw new Error('No staged files hold the UID');
            command('/usr/sbin/setquota', ['-u', String(uid), '0', '0', '0', '0', quotaPath]);
            const cleared = quota(uid);
            if (!cleared || cleared[3] !== owned || limits.some(i => cleared[i] !== 0)) {
                throw new Error('Quota did not clear while staged files hold the UID');
            }
        }
        rows.slice().reverse().forEach(row => {
            const file = retired + row.name.slice(path.basename(home).length);
            if (row.dir) fs.rmdirSync(file);
            else fs.unlinkSync(file);
        });
        sync(root);
    }
    if (quota(uid)) throw new Error('UID still held after cleanup');
    const marker = path.join(backup, 'released');
    if (!fs.existsSync(marker)) writeRecord(marker, hash);
    fs.unlinkSync(transactionFile);
    sync(storage);
    log(recovering ? 'resumed-and-released' : 'released', { uid, app: manifest.name });
    prune(manifest.name);
    return { uid, app: manifest.name };
}

function reclaim(candidate, refreshPlan, activeUid) {
    const uid = candidate.uid;
    const home = path.join(root, 'oap_' + uid);
    const held = quota(uid);
    const owner = fs.lstatSync(path.join(root, 'oap_12201')).uid;
    checkReferences(uid, home);
    const rows = snapshot(home, uid, owner);
    if (!held || !held[3] || held[3] !== rows.filter(row => row.uid === uid).length) {
        throw new Error('UID has ownership outside the public home or missing quota');
    }

    checkSpace();
    const backup = fs.mkdtempSync(path.join(storage, uid + '-'));
    const archive = path.join(backup, 'home.tgz');
    command('tar', ['-czf', archive, '--format', 'pax', '--acls', '--xattrs', '--fflags',
        '-C', root, path.basename(home)]);
    const names = command('tar', ['-tzf', archive], { encoding: 'utf8' }).trim().split('\n')
        .map(name => name.replace(/\/$/, '')).sort();
    if (JSON.stringify(names) !== JSON.stringify(rows.map(row => row.name).sort())) throw new Error('Archive entries differ');
    const links = rows.filter(row => row.link !== null);
    if (links.length) {
        const listing = command('tar', ['-tvf', archive], { encoding: 'utf8' }).split('\n');
        for (const row of links) {
            if (listing.filter(line => line.startsWith('l') && line.endsWith(' ' + row.name + ' -> ' + row.link)).length !== 1) {
                throw new Error('Archive symlink differs at ' + row.name);
            }
        }
    }
    for (const row of rows) {
        if (!row.dir && row.link === null && digest(command('tar', ['-xOf', archive, row.name])) !== row.sha256) {
            throw new Error('Archive data differs');
        }
    }
    fs.writeFileSync(path.join(backup, 'manifest.json'), JSON.stringify({
        uid, name: candidate.name, activeUid, mtime: candidate.mtime, quota: held, archiveSha256: digest(fs.readFileSync(archive)), rows
    }), { mode: 0o600 });
    sync(archive);
    sync(path.join(backup, 'manifest.json'));
    sync(backup);
    sync(storage);

    checkReferences(uid, home);
    if (!refreshPlan() || JSON.stringify(rows) !== JSON.stringify(snapshot(home, uid, owner)) ||
        JSON.stringify(held) !== JSON.stringify(quota(uid))) throw new Error('Candidate changed');

    const transaction = { uid, directory: path.basename(backup) };
    writeRecord(transactionFile, transaction);
    log('staging', { uid, app: candidate.name });
    fs.renameSync(home, path.join(root, '.' + transaction.directory + '-retired'));
    sync(root);
    return finishTransaction(transaction, false);
}

function execute(plans, getPlans) {
    process.umask(0o077);
    if (!fs.existsSync(storage)) fs.mkdirSync(storage, 0o700);
    const results = [];
    if (fs.existsSync(transactionFile)) {
        const recovered = finishTransaction(JSON.parse(fs.readFileSync(transactionFile, 'utf8')), true);
        if (recovered) results.push(recovered);
    }
    const prior = fs.readdirSync(storage).filter(name => /^\d+-/.test(name));
    if (prior.length >= 100) throw new Error('Backup retention cap reached');
    if (fs.readdirSync(root).some(name => /^\.\d+-.*-retired$/.test(name))) {
        throw new Error('Interrupted cleanup requires inspection');
    }
    const pendingFile = path.join(storage, 'pending.json');
    let pending = [];
    if (fs.existsSync(pendingFile)) pending = JSON.parse(fs.readFileSync(pendingFile, 'utf8'));
    plans.forEach(plan => {
        pending = pending.filter(batch => batch.name !== plan.name);
        pending.push(plan);
    });
    const stagingFile = path.join(storage, 'pending.tmp');
    if (fs.existsSync(stagingFile)) fs.unlinkSync(stagingFile);
    fs.writeFileSync(stagingFile, JSON.stringify(pending), { flag: 'wx', mode: 0o600 });
    sync(stagingFile);
    fs.renameSync(stagingFile, pendingFile);
    sync(storage);
    const deadline = Date.now() + 45000;
    for (const plan of pending) {
        for (const candidate of plan.review) {
            if (Date.now() >= deadline || prior.length + results.length >= 100) return results;
            const stillEligible = () => getPlans().some(latest =>
                latest.name === plan.name && latest.activeUid === plan.activeUid &&
                latest.keep.uid === plan.keep.uid && latest.review.some(row =>
                    row.uid === candidate.uid && row.mtime === candidate.mtime && row.version === candidate.version));
            if (!stillEligible()) continue;
            try {
                results.push(reclaim(candidate, stillEligible, plan.activeUid));
            } catch (error) {
                const home = path.join(root, 'oap_' + candidate.uid);
                if (fs.existsSync(transactionFile) || !fs.existsSync(home) ||
                    fs.readdirSync(root).some(name => /^\.\d+-.*-retired$/.test(name))) throw error;
                log('skipped', { uid: candidate.uid, reason: error.message });
                console.error('Skipped UID ' + candidate.uid + ': ' + error.message);
            }
        }
    }
    return results;
}

function run(plans, getPlans) {
    process.umask(0o077);
    if (!fs.existsSync(storage)) fs.mkdirSync(storage, 0o700);
    expireLogs();
    log('started', { groups: plans.map(plan => plan.name) });
    try {
        const results = execute(plans, getPlans);
        log('finished', { released: results.map(row => row.uid) });
        return results;
    } catch (error) {
        log('stopped', { reason: error.message });
        throw error;
    }
}

module.exports = { run, retainNewest };
