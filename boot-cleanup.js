'use strict';

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { execFileSync } = require('child_process');
const manualIdentity = require('./manual-identity');

const storage = '/var/opt/orphan-uid-cleaner/recovery';
const root = '/var/opt/public/oap';
const quotaPath = '/var/opt';
const maxBytes = 192 * 1024 * 1024;
const maxEntries = 2000;
const reserveBytes = 64 * 1024 * 1024;
const bootId = () => fs.readFileSync('/proc/sys/kernel/random/boot_id', 'utf8').trim();
let runId;

function command(file, args, options) {
    return execFileSync(file, args, Object.assign({ timeout: 15000, maxBuffer: 8 * 1024 * 1024 }, options));
}

function digestFile(file) {
    const hash = crypto.createHash('sha256');
    const buffer = Buffer.alloc(256 * 1024);
    const fd = fs.openSync(file, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW);
    try {
        let bytes;
        while ((bytes = fs.readSync(fd, buffer, 0, buffer.length, null)) !== 0) hash.update(buffer.slice(0,bytes));
        return hash.digest('hex');
    } finally { fs.closeSync(fd); }
}

function sync(file) {
    const fd = fs.openSync(file, 'r');
    try { fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
}

function quota(uid, timeout) {
    const output = command('/usr/sbin/repquota', [quotaPath], Object.assign({encoding:'utf8'}, timeout ? {timeout} : {}));
    const row = output.split('\n').find(line => new RegExp('^\\s*#' + uid + '\\s').test(line));
    if (!row) return null;
    const columns = row.trim().split(/\s+/).slice(2, 8).map(Number);
    if (columns.length !== 6 || columns.some(value => !Number.isSafeInteger(value) || value < 0)) {
        throw new Error('Unsupported quota row');
    }
    return columns;
}

function verifyClearedQuota(uid, owned, previous, limits) {
    for (let attempt = 1; attempt <= 3; attempt++) {
        if (attempt > 1) command('/bin/sleep', ['1'], {timeout:1500});
        let observed = null, readError = null;
        try { observed = quota(uid, 1000); }
        catch (error) { readError = error.code || error.message; }
        const passed = observed && observed[3] === owned && limits.every(index => observed[index] === 0);
        log('quota-clear-check', {uid,attempt,expectedInodes:owned,previous,observed,readError,passed:!!passed});
        if (passed) return attempt;
    }
    const error = new Error('Quota did not clear while staged files hold the UID');
    error.code = 'QUOTA_VERIFICATION_PENDING';
    error.uid = uid;
    throw error;
}

function checkReferences(uid, homes) {
    if (!Array.isArray(homes)) homes = [homes];
    const inHome = target => homes.some(home => target === home || target.indexOf(home + '/') === 0);
    const controller = command('/bin/systemctl', ['show', '-p', 'ActiveState', 'oapcontroller.service'], { encoding: 'utf8' });
    if (controller.trim() !== 'ActiveState=inactive') throw new Error('OAP controller already started');
    const reserved = fs.readFileSync(path.join(root, 'oap_12201/security/uids.txt'), 'utf8');
    if (new RegExp('^' + uid + '\\s*=', 'm').test(reserved)) throw new Error('UID reserved');
    const mounts = fs.readFileSync('/proc/mounts', 'utf8').split('\n').map(line => {
        return (line.split(' ')[1] || '').replace(/\\([0-7]{3})/g, (_, octal) => String.fromCharCode(parseInt(octal, 8)));
    });
    if (mounts.some(inHome)) throw new Error('Mounted home');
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
                    if (inHome(target)) throw new Error('Open home reference');
                } catch (error) {
                    if (error.code !== 'ENOENT' && error.code !== 'ESRCH') throw error;
                }
            });
            const maps = fs.readFileSync(proc + '/maps', 'utf8');
            if (homes.some(home => maps.includes(home + '/'))) throw new Error('Mapped home reference');
        } catch (error) {
            if (error.code !== 'ENOENT' && error.code !== 'ESRCH') throw error;
        }
    });
}

function verifyTriggerOwner(uid) {
    const home = path.join(root, 'oap_' + uid);
    const file = path.join(home, 'source/package.json');
    if (fs.realpathSync(file) !== file) throw new Error('Cross-owned trigger package path changed');
    const pkg = JSON.parse(fs.readFileSync(file, 'utf8'));
    if (pkg.name !== 'trigger_service' || pkg.mguLocalOnly === true) throw new Error('Cross-owned file does not belong to a native trigger home');
    const registry = path.join(root, 'oap_12201/data/apps/trigger_service.json');
    const activeUid = Number(JSON.parse(fs.readFileSync(registry, 'utf8')).userId);
    ensureUnclaimed(uid, {name:'trigger_service', activeUid});
    checkReferences(uid, home);
    const usage = quota(uid);
    if (!usage || ![1, 2, 4, 5].some(i => usage[i] > 0)) {
        throw new Error('Cross-owned trigger UID lacks a quota hold');
    }
}

function unexpectedOwner(file, relative, stat, reason) {
    const error = new Error('Unexpected owner UID ' + stat.uid + ' at ' + relative + (reason ? ': ' + reason : ''));
    error.ownerDetails = {file, relative, ownerUid:stat.uid, ownerGid:stat.gid,
        dev:stat.dev, inode:stat.ino, links:stat.nlink, size:stat.size,
        type:stat.isFile() ? 'file' : stat.isDirectory() ? 'directory' : stat.isSymbolicLink() ? 'symlink' : 'other'};
    return error;
}

function diagnoseOwner(uid, details, live = false) {
    const {file,dev,inode} = details;
    const report = Object.assign({}, details);
    delete report.file;
    delete report.dev;
    delete report.inode;
    report.uid = uid;
    report.path = file;
    report.expectedUid = uid;
    report.conventionalGid = uid;
    report.check = 'unexpected-owner';
    report.expectedRegistryApps = [];
    report.lastObservedRegistryApps = [];
    report.expectedProcesses = [];
    report.packageDirectoryExists = null;
    report.expectedQuota = null;
    try {
        const baseline = JSON.parse(fs.readFileSync(path.join(storage,'telemetry-baseline.json'),'utf8'));
        const sample = baseline.previous || baseline.current;
        const registered = sample && sample.registered || {};
        report.lastObservedRegistryBoot = sample && sample.boot || null;
        report.lastObservedRegistryApps = Object.keys(registered).filter(app =>
            registered[app] === uid || registered[app] === report.ownerUid);
    } catch (error) { /* A historical sample may not exist. */ }
    try {
        report.packageDirectoryExists = fs.statSync(path.join(root,'oap_'+uid,'source')).isDirectory();
    } catch (error) { if (error.code === 'ENOENT') report.packageDirectoryExists = false; }
    try { report.expectedQuota = quota(uid,1000); } catch (error) {}

    report.account = null;
    report.registryApps = [];
    report.ownerProcesses = [];
    report.references = [];
    report.incomplete = false;
    report.incompleteReasons = [];
    const incomplete = (check, error) => {
        report.incomplete = true;
        const reason = error ? check + ': ' + (error.code || error.name) : check;
        if (!report.incompleteReasons.includes(reason)) report.incompleteReasons.push(reason);
    };
    if (live) {
        try {
            const basename = path.basename(file);
            const literal = fs.readdirSync(path.dirname(file), {encoding:'buffer'})
                .some(entry => entry.equals(Buffer.from(basename, 'utf8')));
            report.filename = {basename, literal};
            if (!literal) incomplete('filename-no-longer-present');
        } catch (error) { incomplete('filename-verification', error); }
    }
    report.quota = {state:'unavailable'};
    try {
        const current = fs.lstatSync(file);
        if (current.dev !== dev || current.ino !== inode || current.uid !== report.ownerUid) {
            incomplete('file-identity-changed');
        } else if (current.dev !== fs.statSync(quotaPath).dev) {
            report.quota.state = 'different-filesystem';
            incomplete('quota-filesystem-mismatch');
        } else {
            const row = quota(report.ownerUid, 1000);
            report.quota = {state:row ? 'row-present' : 'row-missing', row};
        }
    } catch (error) { incomplete('file-or-quota', error); }
    try {
        fs.readFileSync('/etc/passwd','utf8').split('\n').forEach(line => {
            const fields = line.split(':');
            if (Number(fields[2]) === report.ownerUid && fields[0]) report.account = fields[0];
        });
    } catch (error) { incomplete('passwd', error); }
    try {
        const directory = path.join(root,'oap_12201/data/apps');
        fs.readdirSync(directory).filter(name => name.endsWith('.json')).forEach(name => {
            const info = JSON.parse(fs.readFileSync(path.join(directory,name),'utf8'));
            if (Number(info.userId) === report.ownerUid) report.registryApps.push(name.slice(0,-5));
            if (Number(info.userId) === uid) report.expectedRegistryApps.push(name.slice(0,-5));
        });
    } catch (error) { incomplete('registry', error); }
    const maxMs = live ? 2500 : 1000;
    const maxFds = live ? 10000 : 3000;
    const deadline = Date.now() + maxMs;
    let checked = 0;
    try {
        for (const pid of fs.readdirSync('/proc').filter(name => /^\d+$/.test(name))) {
            if (Date.now() >= deadline || checked >= maxFds) { incomplete('process-scan-budget'); break; }
            const proc = '/proc/' + pid;
            try {
                const status = fs.readFileSync(proc+'/status','utf8');
                const ids = /^Uid:\s+(.*)$/m.exec(status);
                const name = (/^Name:\s+(.*)$/m.exec(status) || [null,''])[1].slice(0,32);
                if (ids && ids[1].trim().split(/\s+/).includes(String(report.ownerUid)) && report.ownerProcesses.length < 20) {
                    report.ownerProcesses.push({pid:Number(pid), name});
                }
                if (ids && ids[1].trim().split(/\s+/).includes(String(uid)) && report.expectedProcesses.length < 20)
                    report.expectedProcesses.push({pid:Number(pid),name});
                const fds = fs.readdirSync(proc+'/fd');
                for (const fd of fds) {
                    if (Date.now() >= deadline || checked >= maxFds) { incomplete('process-scan-budget'); break; }
                    checked++;
                    try {
                        const candidate = fs.statSync(proc+'/fd/'+fd);
                        if (candidate.dev === dev && candidate.ino === inode && report.references.length < 20) {
                            report.references.push({pid:Number(pid),name,kind:'open',fd:Number(fd)});
                            break;
                        }
                    } catch (error) {
                        if (error.code !== 'ENOENT' && error.code !== 'ESRCH') incomplete('process-fd', error);
                    }
                }
                if (fs.readFileSync(proc+'/maps','utf8').split('\n').some(line => line.endsWith(' '+file) ||
                    line.endsWith(' '+file+' (deleted)')) && report.references.length < 20) {
                    report.references.push({pid:Number(pid),name,kind:'mapped'});
                }
            } catch (error) {
                if (error.code !== 'ENOENT' && error.code !== 'ESRCH') incomplete('process-details', error);
            }
        }
    } catch (error) { incomplete('process-list', error); }
    report.processScan = {maxMs, maxFds, checkedFds:checked};
    return report;
}

function snapshot(home, uid, owner, archiveName) {
    const rows = [];
    const dev = fs.lstatSync(home).dev;
    let bytes = 0;
    const triggerOwners = new Set();
    function walk(file) {
        const stat = fs.lstatSync(file);
        const relative = file.slice(home.length + 1) || '.';
        if (stat.dev !== dev) throw new Error('Different filesystem at ' + relative);
        if (stat.uid !== uid && stat.uid !== owner) {
            if (!/^var\/opt\/public\/oap\/oap_\d+$/.test(archiveName || '') ||
                !stat.isFile() || !/^share\/trigger_service\/persist_(privacySettings|cbs)Trigger\.json$/.test(relative)) {
                throw unexpectedOwner(file, relative, stat);
            }
            if (!triggerOwners.has(stat.uid)) {
                try { verifyTriggerOwner(stat.uid); }
                catch (error) { throw unexpectedOwner(file, relative, stat, error.message); }
                triggerOwners.add(stat.uid);
            }
        }
        if (!stat.isDirectory() && !stat.isFile() && !stat.isSymbolicLink()) {
            throw new Error('Unsupported file type at ' + relative);
        }
        if (!stat.isDirectory() && stat.nlink !== 1) throw new Error('Multiple hard links at ' + relative);
        if (!/^[\w ./@+-]+$/.test(file)) throw new Error('Unsupported path at ' + JSON.stringify(relative));
        const link = stat.isSymbolicLink() ? fs.readlinkSync(file) : null;
        if (link !== null && !/^[\w./@+-]+$/.test(link)) {
            throw new Error('Unsupported symlink target at ' + relative);
        }
        if (stat.isFile()) {
            bytes += stat.size;
            if (bytes > maxBytes) throw new Error('Home exceeds backup size limit: at least ' + bytes + ' bytes, limit ' + maxBytes + ' bytes');
        }
        rows.push({ name: (archiveName || path.basename(home)) + file.slice(home.length), uid: stat.uid, gid: stat.gid,
            mode: stat.mode, inode: stat.ino, mtime: stat.mtime.getTime(), dir: stat.isDirectory(),
            link, size: stat.isFile() ? stat.size : 0,
            sha256: stat.isFile() ? digestFile(file) : null });
        if (rows.length > maxEntries) throw new Error('Home exceeds backup entry limit: at least ' + rows.length + ' entries, limit ' + maxEntries);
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
    if (digestFile(path.join(keep.directory, 'home.tgz')) !== keep.sha256) {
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

const pendingFile = path.join(storage, 'pending.json');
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
        boot: bootId(),
        runId, source:'orphan-uid-cleaner',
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

function checkSpace(bytes, entries) {
    const required = 2 * bytes + entries * 8192 + reserveBytes;
    const lines = command('df', ['-Pk', storage], { encoding: 'utf8' }).trim().split('\n');
    const columns = lines[lines.length - 1].trim().split(/\s+/);
    const available = Number(columns[3]);
    if (lines.length < 2 || !/^\d+$/.test(columns[3] || '') ||
        available * 1024 < required) {
        throw new Error('Insufficient verified free space: source=' + bytes + ' bytes, entries=' + entries +
            ', required=' + required + ' bytes, available=' + (Number.isFinite(available) ? available * 1024 : 'unknown'));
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
    if (!active) {
        const error = new Error('Registered counterpart changed');
        error.code = 'COUNTERPART_MOVED';
        throw error;
    }
    const pkg = JSON.parse(fs.readFileSync(path.join(root, 'oap_' + expected.activeUid, 'source/package.json'), 'utf8'));
    if (pkg.name !== expected.name || pkg.mguLocalOnly === true) throw new Error('Registered counterpart changed');
}

function cleanupRoots(uid) {
    const homes = [path.join(root, 'oap_' + uid)];
    const profiles = '/var/opt/personal';
    if (fs.existsSync(profiles)) {
        fs.readdirSync(profiles).sort().forEach(profile => {
            if (!/^[\w.-]+$/.test(profile)) throw new Error('Unsupported profile directory name');
            const home = path.join(profiles, profile, 'oap', 'oap_' + uid);
            if (exists(home)) homes.push(home);
        });
    }
    homes.forEach(home => {
        if (!fs.lstatSync(home).isDirectory() || fs.realpathSync(home) !== home) {
            throw new Error('App or profile home must be a physical directory');
        }
    });
    return homes;
}

function exists(file) {
    try { fs.lstatSync(file); return true; }
    catch (error) { if (error.code === 'ENOENT') return false; throw error; }
}

const companionNames = ['persist_privacySettingsTrigger.json', 'persist_cbsTrigger.json'];
const companionPattern = /^\/var\/opt\/public\/oap\/oap_(\d+)\/share\/trigger_service\/persist_(?:privacySettings|cbs)Trigger\.json$/;

function companionParent(file, uid) {
    const match = companionPattern.exec(file);
    if (!match || Number(match[1]) === uid) throw new Error('Invalid trigger companion path');
    return path.join(root, 'oap_' + match[1]);
}

function verifyCompanion(file, location, uid) {
    const parent = companionParent(file, uid);
    const parentUid = Number(path.basename(parent).slice(4));
    const packageFile = path.join(parent, 'source/package.json');
    if (fs.realpathSync(packageFile) !== packageFile || !quota(parentUid)) {
        throw new Error('Trigger companion host is not a quota-held public home');
    }
    const pkg = JSON.parse(fs.readFileSync(packageFile,'utf8'));
    if (!['ts_battery_guard','ts_servicecall'].includes(pkg.name) || pkg.mguLocalOnly === true) {
        throw new Error('Unexpected trigger companion host app');
    }
    const registry = path.join(root, 'oap_12201/data/apps', pkg.name + '.json');
    const activeUid = Number(JSON.parse(fs.readFileSync(registry,'utf8')).userId);
    ensureUnclaimed(parentUid, {name:pkg.name,activeUid});
    checkReferences(parentUid, parent);
    const stat = fs.lstatSync(location);
    if (!stat.isFile() || stat.uid !== uid || stat.nlink !== 1 || fs.realpathSync(location) !== location) {
        throw new Error('Trigger companion owner or path changed');
    }
}

function findCompanions(uid) {
    const files = [];
    fs.readdirSync(root).sort().filter(name => /^oap_\d+$/.test(name) && name !== 'oap_' + uid)
        .forEach(name => companionNames.forEach(basename => {
            const file = path.join(root,name,'share/trigger_service',basename);
            if (exists(file) && fs.lstatSync(file).uid === uid) {
                verifyCompanion(file,file,uid);
                files.push(file);
            }
        }));
    return files;
}

function transactionRoots(uid, directory, manifest) {
    const publicHome = path.join(root, 'oap_' + uid);
    const homes = manifest.homes || [publicHome];
    if (!Array.isArray(homes) || homes[0] !== publicHome || new Set(homes).size !== homes.length ||
        homes.slice(1).some(home => (
            !new RegExp('^/var/opt/personal/[\\w.-]+/oap/oap_' + uid + '$').test(home) &&
            !(manifest.name === 'trigger_service' && companionPattern.test(home))
        ) || path.normalize(home) !== home)) throw new Error('Invalid recovery paths');
    return homes.map((home, index) => ({
        home,
        companion: companionPattern.test(home),
        name: manifest.homes ? home.slice(1) : path.basename(home),
        retired: path.join(path.dirname(home), '.' + directory + (index ? '-' + index : '') + '-retired')
    }));
}

function finishTransaction(transaction, recovering) {
    const uid = transaction.uid;
    if (!Number.isSafeInteger(uid) || !new RegExp('^' + uid + '-[A-Za-z0-9]+$').test(transaction.directory)) {
        throw new Error('Invalid recovery transaction');
    }
    const backup = path.join(storage, transaction.directory);
    const manifest = JSON.parse(fs.readFileSync(path.join(backup, 'manifest.json'), 'utf8'));
    const hash = digestFile(path.join(backup, 'home.tgz'));
    if (manifest.uid !== uid || hash !== manifest.archiveSha256) throw new Error('Recovery archive verification failed');

    const roots = transactionRoots(uid, transaction.directory, manifest);
    const owner = fs.lstatSync(path.join(root, 'oap_12201')).uid;
    const original = new Map(manifest.rows.map(row => [row.name, row]));
    try { ensureUnclaimed(uid, manifest); }
    catch (error) {
        if (!recovering || error.code !== 'COUNTERPART_MOVED') throw error;
        const paused = path.join(backup,'paused-transaction.json');
        if (exists(paused)) throw new Error('Paused recovery record already exists');
        fs.renameSync(transactionFile,paused);
        sync(backup);
        sync(storage);
        log('transaction-paused',{uid,app:manifest.name,reason:error.message,backup:transaction.directory});
        return null;
    }
    let rows = [];
    let toStage = [];
    const anyRetired = roots.some(entry => exists(entry.retired));
    checkReferences(uid, roots.reduce((paths, entry) => paths.concat(entry.home, entry.retired), []));
    roots.forEach(entry => {
        const live = exists(entry.home), staged = exists(entry.retired);
        if (live && staged) throw new Error('Original UID path is occupied');
        if (!live && !staged) return;
        const location = live ? entry.home : entry.retired;
        if (entry.companion) verifyCompanion(entry.home,location,uid);
        else if (!fs.lstatSync(location).isDirectory() || fs.realpathSync(location) !== location) {
            throw new Error('Recovery path changed');
        }
        const entries = snapshot(location, uid, owner, entry.name);
        entries.forEach(row => {
            const saved = original.get(row.name);
            if (!saved || Object.keys(saved).some(key => !(staged && row.dir && key === 'mtime') && saved[key] !== row[key])) {
                throw new Error('Files no longer match the recovery inventory');
            }
        });
        if (live) {
            const expected = manifest.rows.filter(row => row.name === entry.name || row.name.indexOf(entry.name + '/') === 0);
            if (entries.length !== expected.length) throw new Error('Original home differs from its backup');
            toStage.push(entry);
        }
        rows = rows.concat(entries.map(row => ({row,entry})));
    });
    if (recovering && !anyRetired && toStage.length) {
        if (toStage.length !== roots.length) throw new Error('Recovery roots are incomplete');
        fs.unlinkSync(transactionFile);
        sync(storage);
        log('retry-original', { uid });
        return null;
    }
    if (toStage.length) {
        const held = quota(uid);
        if (rows.length !== manifest.rows.length || JSON.stringify(held) !== JSON.stringify(manifest.quota)) {
            throw new Error('Partially staged transaction changed');
        }
        toStage.forEach(entry => {
            fs.renameSync(entry.home, entry.retired);
            sync(path.dirname(entry.home));
        });
    }
    if (rows.length) {
        const owned = rows.filter(item => item.row.uid === uid).length;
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
            if (verifyClearedQuota(uid, owned, current, limits) > 1) {
                ensureUnclaimed(uid, manifest);
                checkReferences(uid, roots.reduce((paths, entry) => paths.concat(entry.home, entry.retired), []));
            }
        }
        rows.reverse().forEach(({row,entry}) => {
            const file = entry.retired + row.name.slice(entry.name.length);
            if (row.dir) fs.rmdirSync(file);
            else fs.unlinkSync(file);
        });
        roots.forEach(entry => sync(path.dirname(entry.home)));
    }
    if (quota(uid)) throw new Error('UID still held after cleanup');
    const marker = path.join(backup, 'released');
    if (!fs.existsSync(marker)) writeRecord(marker, hash);
    const events = path.join(storage,'release-events');
    try { fs.mkdirSync(events,0o700); }
    catch (error) { if (error.code !== 'EEXIST') throw error; }
    sync(storage);
    const id = path.basename(backup);
    const eventFile = path.join(events,id+'.json');
    if (!fs.existsSync(eventFile)) writeRecord(eventFile,{
        id,uid,app:manifest.name,boot:bootId(),originBoot:transaction.boot || null,
        at:new Date().toISOString(),recovered:recovering
    });
    fs.unlinkSync(transactionFile);
    sync(storage);
    log(recovering ? 'resumed-and-released' : 'released', { uid, app: manifest.name });
    prune(manifest.name);
    return { uid, app: manifest.name };
}

function verifyArchive(archive, backup, rows) {
    const names = command('tar', ['-tzf', archive], { encoding: 'utf8' }).trim().split('\n')
        .map(name => name.replace(/\/$/, '')).sort();
    if (JSON.stringify(names) !== JSON.stringify(rows.map(row => row.name).sort())) throw new Error('Archive entries differ');
    const verification = fs.mkdtempSync(path.join(backup, 'verify-'));
    function remove(file) {
        if (fs.lstatSync(file).isDirectory()) {
            fs.readdirSync(file).forEach(name => remove(path.join(file, name)));
            fs.rmdirSync(file);
        } else fs.unlinkSync(file);
    }
    try {
        command('tar', ['-xf', archive, '-C', verification, '--no-same-owner', '--no-acls', '--no-xattrs', '--no-fflags'],
            {timeout: 20000});
        for (const row of rows) {
            const file = path.join(verification, row.name);
            if (fs.realpathSync(path.dirname(file)) !== path.dirname(file)) throw new Error('Archive parent changed');
            const stat = fs.lstatSync(file);
            const matches = row.dir ? stat.isDirectory() : row.link !== null ?
                stat.isSymbolicLink() && fs.readlinkSync(file) === row.link :
                stat.isFile() && stat.size === row.size && digestFile(file) === row.sha256;
            if (!matches) throw new Error('Archive data differs at ' + row.name);
        }
    } finally { remove(verification); }
}

function reclaim(candidate, refreshPlan, activeUid, timing) {
    let split = process.hrtime();
    const mark = phase => {
        const elapsed = process.hrtime(split);
        timing[phase] = Math.round(elapsed[0] * 1000 + elapsed[1] / 1e6);
        split = process.hrtime();
    };
    const uid = candidate.uid;
    let homes = cleanupRoots(uid);
    const held = quota(uid);
    if (!held) throw new Error('UID quota row is missing');
    const owner = fs.lstatSync(path.join(root, 'oap_12201')).uid;
    const scan = roots => {
        checkReferences(uid, roots);
        return roots.reduce((all, home) => all.concat(snapshot(home, uid, owner, home.slice(1))), []);
    };
    let rows = scan(homes);
    const includeCompanions = candidate.name === 'trigger_service' &&
        held[3] > rows.filter(row => row.uid === uid).length;
    if (includeCompanions) {
        homes = homes.concat(findCompanions(uid));
        rows = scan(homes);
    }
    const bytes = rows.reduce((total,row) => total + row.size, 0);
    if (rows.length > maxEntries || bytes > maxBytes) {
        throw new Error('Combined backup exceeds budget: ' + bytes + ' bytes, ' + rows.length +
            ' entries; limits ' + maxBytes + ' bytes, ' + maxEntries + ' entries');
    }
    const owned = rows.filter(row => row.uid === uid).length;
    if (!held[3] || held[3] !== owned) {
        throw new Error('UID quota ownership mismatch: quota=' + held[3] +
            ', archived=' + owned + ', homes=' + homes.length);
    }
    mark('ownershipMs');
    checkSpace(bytes, rows.length);
    log('backup-size', {uid, app:candidate.name, bytes, entries:rows.length});
    const backup = fs.mkdtempSync(path.join(storage, uid + '-'));
    const archive = path.join(backup, 'home.tgz');
    log('backup-started', {uid, app:candidate.name});
    command('tar', ['-czf', archive, '--format', 'pax', '--acls', '--xattrs', '--fflags',
        '-C', '/'].concat(homes.map(home => home.slice(1))));
    verifyArchive(archive, backup, rows);
    mark('backupMs');
    fs.writeFileSync(path.join(backup, 'manifest.json'), JSON.stringify({
        uid, name: candidate.name, activeUid, homes, mtime: candidate.mtime, quota: held, archiveSha256: digestFile(archive), rows
    }), { mode: 0o600 });
    sync(archive);
    sync(path.join(backup, 'manifest.json'));
    sync(backup);
    sync(storage);
    log('backup-verified', {uid, app:candidate.name});

    if (!refreshPlan() || JSON.stringify(homes) !== JSON.stringify(cleanupRoots(uid).concat(includeCompanions ? findCompanions(uid) : [])) ||
        JSON.stringify(rows) !== JSON.stringify(scan(homes)) ||
        JSON.stringify(held) !== JSON.stringify(quota(uid))) throw new Error('Candidate changed');

    const transaction = { uid, directory: path.basename(backup), boot:bootId(), runId };
    writeRecord(transactionFile, transaction);
    log('staging', { uid, app: candidate.name });
    mark('recheckMs');
    const outcome = finishTransaction(transaction, false);
    mark('releaseMs');
    return outcome;
}

function pausedRecoveries() {
    const uids = new Set(), staged = new Set();
    for (const directory of fs.readdirSync(storage).filter(name => /^\d+-[A-Za-z0-9]+$/.test(name))) {
        const backup = path.join(storage,directory);
        const record = path.join(backup,'paused-transaction.json');
        if (!exists(record)) continue;
        const transaction = JSON.parse(fs.readFileSync(record,'utf8'));
        const manifest = JSON.parse(fs.readFileSync(path.join(backup,'manifest.json'),'utf8'));
        if (transaction.directory !== directory || transaction.uid !== manifest.uid ||
            Number(directory.split('-')[0]) !== manifest.uid) throw new Error('Invalid paused recovery record');
        uids.add(manifest.uid);
        transactionRoots(manifest.uid,directory,manifest).forEach(entry => staged.add(entry.retired));
    }
    return {uids,staged};
}

function execute(plans, getPlans, results, skips, summary) {
    let recoveredUid = null;
    if (fs.existsSync(transactionFile)) {
        const transaction = JSON.parse(fs.readFileSync(transactionFile, 'utf8'));
        log('transaction-resume', {uid:transaction.uid, originBoot:transaction.boot || null,
            originRunId:transaction.runId || null});
        const recovered = finishTransaction(transaction, true);
        if (recovered) {
            results.push(recovered);
            recoveredUid = recovered.uid;
        }
    }
    const paused = pausedRecoveries();
    const unexpectedStaging = () => fs.readdirSync(root).some(name =>
        /^\.\d+-.*-retired$/.test(name) && !paused.staged.has(path.join(root,name)));
    if (unexpectedStaging()) {
        throw new Error('Interrupted cleanup requires inspection');
    }
    const deadline = Date.now() + 45000;
    const manualDirectory = '/var/opt/mgu-cleaner-status/manual-queue';
    const legacy = '/var/opt/mgu-cleaner-status/manual-request.json';
    const sources = fs.existsSync(legacy) ? [legacy] : [];
    if (fs.existsSync(manualDirectory)) {
        sources.push(...fs.readdirSync(manualDirectory).sort()
            .filter(name => /^\d{13}-[a-f0-9]{16}\.json$/.test(name))
            .map(name => path.join(manualDirectory,name)));
    }
    const manualBatches = sources.map(file => {
        const saved = JSON.parse(fs.readFileSync(file,'utf8'));
        return {file,items:Array.isArray(saved) ? saved : [saved]};
    });
    const manualUids = new Set(manualBatches.reduce((uids,batch) => uids.concat(batch.items.map(item => item.uid)),[]));
    for (const batch of manualBatches) {
        while (batch.items.length) {
            if (Date.now() >= deadline || fs.readdirSync(storage).filter(name => /^\d+-/.test(name)).length >= 100) {
                log('deferred',{reason:'manual-queue-budget',remaining:batch.items.length});
                break;
            }
            const requested = batch.items[0];
            const plan = requested.uid !== recoveredUid && !paused.uids.has(requested.uid) && getPlans().find(batch => batch.name === requested.app && batch.activeUid === requested.activeUid &&
                batch.review.some(row => row.uid === requested.uid && row.mtime === requested.mtime));
            if (plan) {
                const row = plan.review.find(item => item.uid === requested.uid);
                let identityMismatch;
                const stillEligible = () => {
                    let stat;
                    const directory = path.join(root,'oap_'+row.uid);
                    let observed = null;
                    try {
                        stat = fs.lstatSync(directory);
                        if (requested.identity) observed = manualIdentity.capture(directory,stat);
                    }
                    catch (error) { if (error.code === 'ENOENT') return false; throw error; }
                    const matches = manualIdentity.matches(requested,stat,observed);
                    if (!matches) identityMismatch = {deviceChanged:stat.dev !== requested.device,
                        inodeChanged:stat.ino !== requested.inode,mtimeChanged:stat.mtime.getTime() !== requested.mtime,
                        fingerprintChanged:!!requested.identity && (!observed || observed.packageHash !== requested.identity.packageHash)};
                    return matches && getPlans().some(batch =>
                            batch.activeUid === requested.activeUid && batch.name === requested.app &&
                            batch.review.some(item => item.uid === row.uid && item.mtime === requested.mtime));
                };
                if (stillEligible()) {
                    summary.attempted++;
                    try {
                        const timing = {}, started = Date.now();
                        results.push(reclaim(row, stillEligible, plan.activeUid, timing));
                        summary.successful.push(Object.assign({totalMs:Date.now()-started},timing));
                        log('manual-released', {uid:row.uid, app:plan.name});
                    } catch (error) {
                        if (fs.existsSync(transactionFile)) throw error;
                        skips.set(row.uid,error.message);
                        if (error.ownerDetails) log('ownership-diagnostic', diagnoseOwner(row.uid,error.ownerDetails));
                        log('manual-skipped', {uid:row.uid, reason:error.message});
                    }
                } else log('manual-skipped',{uid:requested.uid,reason:'Home changed since confirmation',identityMismatch});
            } else if (requested.uid === recoveredUid) log('manual-released',{uid:requested.uid,app:requested.app});
            else log('manual-skipped',{uid:requested.uid,reason:paused.uids.has(requested.uid) ?
                'Interrupted recovery paused for inspection' : 'Candidate no longer eligible'});
            batch.items.shift();
            if (batch.items.length) writeRecord(batch.file,batch.items);
            else {
                fs.unlinkSync(batch.file);
                sync(path.dirname(batch.file));
            }
        }
    }
    if (fs.existsSync('/var/opt/mgu-cleaner-status/automatic-off')) {
        summary.stopReason = 'automatic-off';
        log('deferred', {reason:summary.stopReason});
        return results;
    }
    let pending = fs.existsSync(pendingFile) ? JSON.parse(fs.readFileSync(pendingFile, 'utf8')) : [];
    const carried = new Set(pending);
    plans.forEach(plan => {
        const previous = pending.find(batch => batch.name === plan.name);
        if (!previous || previous.activeUid !== plan.activeUid || previous.keep.uid !== plan.keep.uid) {
            pending = pending.filter(batch => batch.name !== plan.name);
            pending.push(plan);
        }
    });
    log('queue-loaded', {groups:pending.map(batch => ({app:batch.name,
        source:carried.has(batch) ? 'carried-over' : 'current-scan', candidates:batch.review.length}))});
    writeRecord(pendingFile, pending);
    let attempted = 0;
    const retry = new Set([...manualUids,...paused.uids]);
    while (pending.length) {
        const backlog = pending.reduce((total, batch) => total + batch.review.length, 0);
        const limit = Date.now() >= deadline ? 'time-budget' :
            fs.readdirSync(storage).filter(name => /^\d+-/.test(name)).length >= 100 ? 'backup-cap' : null;
        if (limit) {
            summary.stopReason = limit;
            log('deferred', { reason: limit, attempted, backlog });
            break;
        }
        let untried = true;
        const eligible = row => !retry.has(row.uid) && (!untried || !row.deferred);
        let index = pending.findIndex(batch => batch.review.some(eligible));
        if (index < 0) {
            untried = false;
            index = pending.findIndex(batch => batch.review.some(eligible));
        }
        if (index < 0) {
            summary.stopReason = 'retry-on-next-boot';
            log('deferred', { reason: summary.stopReason, attempted, backlog });
            break;
        }
        const plan = pending[index];
        const candidateIndex = plan.review.findIndex(eligible);
        const candidate = plan.review[candidateIndex];
        const stillEligible = () => getPlans().some(latest =>
            latest.name === plan.name && latest.activeUid === plan.activeUid &&
            latest.keep.uid === plan.keep.uid && latest.review.some(row =>
                row.uid === candidate.uid && row.mtime === candidate.mtime && row.version === candidate.version));
        if (stillEligible()) {
            attempted++;
            summary.attempted++;
            log('attempting', {uid:candidate.uid, app:plan.name,
                queueSource:carried.has(plan) ? 'carried-over' : 'current-scan'});
            let released = false;
            const timing = {}, started = process.hrtime();
            try {
                results.push(reclaim(candidate, stillEligible, plan.activeUid, timing));
                released = true;
            } catch (error) {
                const home = path.join(root, 'oap_' + candidate.uid);
                if (fs.existsSync(transactionFile) || !fs.existsSync(home) ||
                    unexpectedStaging()) throw error;
                skips.set(candidate.uid, error.message);
                log('skipped', { uid: candidate.uid, reason: error.message });
                if (error.ownerDetails) log('ownership-diagnostic', diagnoseOwner(candidate.uid, error.ownerDetails));
                console.error('Skipped UID ' + candidate.uid + ': ' + error.message);
                if (error.ownerDetails || /UID quota (ownership mismatch|row is missing)|Insufficient verified free space/.test(error.message)) {
                    candidate.deferred = true;
                    candidate.deferReason = error.message;
                    candidate.retryOwnership = Boolean(error.ownerDetails);
                    retry.add(candidate.uid);
                    writeRecord(pendingFile, pending);
                    continue;
                }
            } finally {
                const elapsed = process.hrtime(started);
                const totalMs = Math.round(elapsed[0] * 1000 + elapsed[1] / 1e6);
                if (released) summary.successful.push(Object.assign({totalMs},timing));
                log('timing', {uid:candidate.uid, app:plan.name,totalMs,phases:timing});
            }
        }
        plan.review.splice(candidateIndex, 1);
        if (!plan.review.length) pending.splice(index, 1);
        writeRecord(pendingFile, pending);
    }
    return results;
}

// Shared, bounded view for head-unit apps. Recovery logs and archives stay private.
function publishStatus(current) {
    const directory = '/var/opt/mgu-cleaner-status';
    try { fs.mkdirSync(directory, 0o700); }
    catch (error) { if (error.code !== 'EEXIST') throw error; }
    const stat = fs.lstatSync(directory);
    if (!stat.isDirectory() || stat.uid !== 0 || (stat.mode & 0o022))
        throw new Error('Unsafe cleaner status directory');
    const file = path.join(directory, 'status.json');
    let history = [];
    if (fs.existsSync(file)) {
        const previous = JSON.parse(fs.readFileSync(file, 'utf8'));
        if (previous.schema === 1 && Array.isArray(previous.history)) history = previous.history;
    }
    const label = reason => {
        if (/owner|quota/i.test(reason)) return 'Ownership or quota check';
        if (/backup|archive|space/i.test(reason)) return 'Backup or storage check';
        if (/running|reference|mount/i.test(reason)) return 'Home in use';
        return 'Eligibility check';
    };
    const recent = {at:current.at, outcome:current.outcome, released:current.run.released,
        stopReason:current.run.stopReason === 'quota-verification-pending'
            ? 'UID ' + current.run.pendingUid + ' · Quota verification pending' : current.run.stopReason,
        apps:current.apps.filter(app => app.released.length)
            .map(app => ({app:app.app,uids:app.released}))};
    const apps = current.apps.filter(app => app.orphanedCount).map(app => ({
        app:app.app, orphaned:app.orphanedCount, ready:app.ready || 0, deferred:app.deferred || 0,
        skipped:(app.statuses || []).filter(row => row.reason).map(row => ({uid:row.uid,reason:label(row.reason)}))
    }));
    const temp = file + '.' + process.pid + '.next';
    try {
        fs.writeFileSync(temp, JSON.stringify({schema:1, at:current.at, counts:current.after,
            apps, history:[recent].concat(history.filter(row => row.at !== recent.at)).slice(0,12)}),
            {flag:'wx',mode:0o600});
        fs.renameSync(temp,file);
    } finally {
        if (fs.existsSync(temp)) fs.unlinkSync(temp);
    }
}

function saveInventory(report, results, outcome, skips, runSummary) {
    if (!report) return;
    try {
        const current = path.join(storage, 'uid-report.json');
        const previous = fs.existsSync(current) ? JSON.parse(fs.readFileSync(current,'utf8')) : null;
        if (previous) writeRecord(current + '.previous', previous);
        const pending = fs.existsSync(pendingFile) ? JSON.parse(fs.readFileSync(pendingFile, 'utf8')) : [];
        const after = report.after(results, pending, skips, previous);
        const inventory = {at:new Date().toISOString(), boot:bootId(), runId,
            outcome, run:runSummary, before:report.before, after:after.totals, apps:after.apps};
        writeRecord(current, inventory);
        try { publishStatus(inventory); }
        catch (error) { log('shared-status-unavailable', {reason:error.code || error.message}); }
        log('inventory', {before:report.before, after:after.totals, report:'uid-report.json'});
    } catch (error) {
        console.error('Final UID inventory unavailable: ' + error.message);
    }
}

function run(plans, getPlans, report) {
    process.umask(0o077);
    if (!fs.existsSync(storage)) fs.mkdirSync(storage, 0o700);
    expireLogs();
    runId = crypto.randomBytes(8).toString('hex');
    log('started', {groups:plans.map(plan => plan.name),
        uptimeSeconds:Number(fs.readFileSync('/proc/uptime','utf8').split(' ')[0]),
        invocationId:/^[0-9a-f]{32}$/i.test(process.env.INVOCATION_ID || '') ? process.env.INVOCATION_ID : null});
    const results = [], skips = new Map(), started = process.hrtime();
    const summary = {stopReason:'queue-drained', attempted:0, successful:[]};
    function conclusion() {
        const elapsed = process.hrtime(started);
        const averages = {};
        if (summary.successful.length) Object.keys(summary.successful[0]).forEach(phase => {
            averages[phase] = Math.round(summary.successful.reduce((total,row) => total + row[phase],0) /
                summary.successful.length);
        });
        const result = {elapsedMs:Math.round(elapsed[0] * 1000 + elapsed[1] / 1e6), stopReason:summary.stopReason,
            attempted:summary.attempted, released:results.length, timedReleases:summary.successful.length, averageMs:averages};
        if (summary.pendingUid !== undefined) result.pendingUid = summary.pendingUid;
        return result;
    }
    try {
        execute(plans, getPlans, results, skips, summary);
        const runSummary = conclusion();
        saveInventory(report, results, 'finished', skips, runSummary);
        log('finished', { released: results.map(row => row.uid), summary:runSummary });
        return results;
    } catch (error) {
        summary.stopReason = error.code === 'QUOTA_VERIFICATION_PENDING' ? 'quota-verification-pending' : 'error';
        if (error.code === 'QUOTA_VERIFICATION_PENDING') summary.pendingUid = error.uid;
        const runSummary = conclusion();
        saveInventory(report, results, 'stopped', skips, runSummary);
        log('stopped', { reason: error.message, summary:runSummary });
        throw error;
    }
}

function inspectDownloads(home, deadline) {
    const directory = path.join(home, 'share/downloads');
    const entries = [], issues = [];
    let truncated = false;
    let device;
    try {
        const stat = fs.lstatSync(directory);
        if (!stat.isDirectory() || fs.realpathSync(directory) !== directory ||
            stat.dev !== fs.lstatSync(home).dev) {
            return {entries, issues:['downloads is not a local directory'], truncated:true};
        }
        device = stat.dev;
    } catch (error) {
        if (error.code === 'ENOENT') return null;
        return {entries, issues:[error.code || error.name], truncated:true};
    }
    function walk(parent) {
        for (const name of fs.readdirSync(parent).sort()) {
            if (entries.length + issues.length >= 128 || Date.now() >= deadline) {
                truncated = true;
                return;
            }
            const file = path.join(parent, name);
            const relative = path.relative(directory, file);
            try {
                const stat = fs.lstatSync(file);
                if (stat.dev !== device) {
                    issues.push({path:relative, reason:'different-filesystem'});
                    continue;
                }
                const type = stat.isDirectory() ? 'directory' :
                    stat.isSymbolicLink() ? 'symlink' : stat.isFile() ? 'file' : 'other';
                entries.push({path:relative, type, uid:stat.uid, gid:stat.gid,
                    bytes:stat.size, mtimeMs:stat.mtime.getTime()});
                if (type === 'directory') {
                    if (fs.realpathSync(file) !== file) {
                        issues.push({path:relative, reason:'directory-path-changed'});
                        continue;
                    }
                    walk(file);
                    if (truncated) return;
                }
            } catch (error) {
                issues.push({path:relative, reason:error.code || error.name});
            }
        }
    }
    try { walk(directory); }
    catch (error) { issues.push(error.code || error.name); }
    return {entries, issues, truncated};
}

function inspectUnexpectedOwners(uid, maxDiagnostics = 5) {
    const homes = cleanupRoots(uid);
    const owner = fs.lstatSync(path.join(root, 'oap_12201')).uid;
    const diagnostics = [];
    let visited = 0, truncated = false;
    const deadline = Date.now() + 5000;
    function walk(file, home, dev) {
        if (truncated || ++visited > 4000 || Date.now() > deadline) { truncated = true; return; }
        const stat = fs.lstatSync(file);
        if (stat.dev !== dev) { truncated = true; return; }
        if (stat.uid !== uid && stat.uid !== owner) {
            diagnostics.push(diagnoseOwner(uid, unexpectedOwner(file, file.slice(home.length + 1) || '.', stat).ownerDetails, true));
            if (diagnostics.length >= maxDiagnostics) { truncated = true; return; }
        }
        if (stat.isDirectory()) {
            for (const name of fs.readdirSync(file)) {
                if (truncated) break;
                walk(path.join(file, name), home, dev);
            }
        }
    }
    const downloadsDeadline = Date.now() + 500;
    const downloads = homes.slice(0, 4).map((home, index) => {
        const report = inspectDownloads(home, downloadsDeadline);
        return report && Object.assign({homeIndex:index}, report);
    }).filter(Boolean);
    homes.forEach(home => walk(home, home, fs.lstatSync(home).dev));
    return {uid, homes:homes.length, visited, truncated, diagnostics, downloads, downloadsHomesOmitted:Math.max(0, homes.length - 4)};
}

function retryOwnershipDiagnostics(isHeld) {
    const pending = fs.existsSync(pendingFile) ? JSON.parse(fs.readFileSync(pendingFile, 'utf8')) : [];
    const latest = new Map();
    for (const file of [logFile + '.previous', logFile]) {
        if (!fs.existsSync(file)) continue;
        fs.readFileSync(file,'utf8').split('\n').forEach(line => {
            try {
                const row = JSON.parse(line);
                if (row.event === 'manual-skipped' || row.event === 'manual-released')
                    latest.set(row.uid,row);
            } catch (error) { /* A partial log line is not a result. */ }
        });
    }
    const manual = Array.from(latest.values()).reverse().filter(row =>
        row.event === 'manual-skipped' && /unexpected owner UID/i.test(row.reason || ''));
    const candidates = manual.map(row => row.uid).concat(
        pending.reduce((all,batch) => all.concat(batch.review.filter(row => row.retryOwnership).map(row => row.uid)),[]));
    const reports = [];
    for (const uid of new Set(candidates)) {
        if (!isHeld(uid)) continue;
        let result;
        try { result = inspectUnexpectedOwners(uid,1); }
        catch (error) { result = {uid,incomplete:true,reason:error.code || error.name}; }
        reports.push(result);
        const attempt = manual.find(row => row.uid === uid);
        if (attempt) {
            const diagnostic = (result.diagnostics || [])[0];
            try {
                writeRecord(path.join(storage,'manual-followup-'+uid+'.json'), {
                    attemptAt:attempt.at, at:new Date().toISOString(),
                    ownerUid:diagnostic && diagnostic.ownerUid,
                    quota:diagnostic && diagnostic.quota && diagnostic.quota.state,
                    references:diagnostic && diagnostic.references.length,
                    incompleteReasons:diagnostic && diagnostic.incompleteReasons,
                    truncated:!!result.truncated, error:result.reason
                });
            } catch (error) { console.error('Manual ownership follow-up could not be saved'); }
        }
        if (reports.length >= 3) break;
    }
    return reports;
}

module.exports = { run, retainNewest, inspectUnexpectedOwners, retryOwnershipDiagnostics };
