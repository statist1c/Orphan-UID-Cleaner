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
        if (stat.dev !== dev || (stat.uid !== uid && stat.uid !== owner) ||
            (!stat.isDirectory() && (!stat.isFile() || stat.nlink !== 1))) {
            throw new Error('Unsupported file type, ownership or mount');
        }
        if (!/^[\w./@+-]+$/.test(file)) throw new Error('Unsupported path');
        if (stat.isFile()) {
            bytes += stat.size;
            if (bytes > maxBytes) throw new Error('Home exceeds per-boot backup budget');
        }
        rows.push({ name: file.slice(root.length + 1), uid: stat.uid, gid: stat.gid,
            mode: stat.mode, inode: stat.ino, mtime: stat.mtime.getTime(), dir: stat.isDirectory(),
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

function reclaim(candidate, refreshPlan) {
    const uid = candidate.uid;
    const home = path.join(root, 'oap_' + uid);
    const held = quota(uid);
    const owner = fs.lstatSync(path.join(root, 'oap_12201')).uid;
    checkReferences(uid, home);
    const rows = snapshot(home, uid, owner);
    if (!held || !held[3] || held[3] !== rows.filter(row => row.uid === uid).length) {
        throw new Error('UID has ownership outside the public home or missing quota');
    }

    const backup = fs.mkdtempSync(path.join(storage, uid + '-'));
    const archive = path.join(backup, 'home.tgz');
    command('tar', ['-czf', archive, '--format', 'pax', '--acls', '--xattrs', '--fflags',
        '-C', root, path.basename(home)]);
    const names = command('tar', ['-tzf', archive], { encoding: 'utf8' }).trim().split('\n')
        .map(name => name.replace(/\/$/, '')).sort();
    if (JSON.stringify(names) !== JSON.stringify(rows.map(row => row.name).sort())) throw new Error('Archive entries differ');
    for (const row of rows) {
        if (!row.dir && digest(command('tar', ['-xOf', archive, row.name])) !== row.sha256) {
            throw new Error('Archive data differs');
        }
    }
    fs.writeFileSync(path.join(backup, 'manifest.json'), JSON.stringify({
        uid, name: candidate.name, mtime: candidate.mtime, quota: held, archiveSha256: digest(fs.readFileSync(archive)), rows
    }), { mode: 0o600 });
    sync(archive);
    sync(path.join(backup, 'manifest.json'));
    sync(backup);
    sync(storage);

    checkReferences(uid, home);
    if (!refreshPlan() || JSON.stringify(rows) !== JSON.stringify(snapshot(home, uid, owner)) ||
        JSON.stringify(held) !== JSON.stringify(quota(uid))) throw new Error('Candidate changed');

    const retired = path.join(root, '.' + path.basename(backup) + '-retired');
    fs.renameSync(home, retired);
    sync(root);
    command('/usr/sbin/setquota', ['-u', String(uid), '0', '0', '0', '0', quotaPath]);
    const current = quota(uid);
    if (!current || current[3] !== held[3] || [1, 2, 4, 5].some(i => current[i] !== 0)) {
        throw new Error('Quota did not clear with retired files still holding the UID');
    }
    rows.slice().reverse().forEach(row => {
        const file = retired + row.name.slice(path.basename(home).length);
        if (row.dir) fs.rmdirSync(file);
        else fs.unlinkSync(file);
    });
    sync(root);
    if (quota(uid)) throw new Error('UID still held after cleanup');
    const marker = path.join(backup, 'released');
    fs.writeFileSync(marker, digest(fs.readFileSync(archive)), { mode: 0o600, flag: 'wx' });
    sync(marker);
    sync(backup);
    prune(candidate.name);
    return { uid, app: candidate.name };
}

function run(plans, getPlans) {
    process.umask(0o077);
    if (!fs.existsSync(storage)) fs.mkdirSync(storage, 0o700);
    const prior = fs.readdirSync(storage);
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
    const results = [];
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
                results.push(reclaim(candidate, stillEligible));
            } catch (error) {
                const home = path.join(root, 'oap_' + candidate.uid);
                if (!fs.existsSync(home) ||
                    fs.readdirSync(root).some(name => /^\.\d+-.*-retired$/.test(name))) throw error;
                console.error('Skipped UID ' + candidate.uid + ': ' + error.message);
            }
        }
    }
    return results;
}

module.exports = { run, retainNewest };
