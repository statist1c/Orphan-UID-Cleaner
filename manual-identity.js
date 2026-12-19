'use strict';

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

function stableMount(directory) {
    let best = null;
    for (const line of fs.readFileSync('/proc/self/mountinfo','utf8').trim().split('\n')) {
        const parts = line.split(' - ');
        if (parts.length !== 2) continue;
        const fields = parts[0].split(' ');
        const point = fields[4];
        if (directory !== point && !directory.startsWith(point === '/' ? '/' : point + '/')) continue;
        const filesystem = parts[1].split(' ');
        if (!best || point.length >= best[0].length)
            best = [point,fields[3],filesystem[0],filesystem[1]];
    }
    return best && JSON.stringify(best);
}

function capture(directory, stat) {
    const file = path.join(directory,'source/package.json');
    if (!stat.isDirectory() || fs.realpathSync(directory) !== directory ||
        fs.realpathSync(file) !== file || !fs.lstatSync(file).isFile()) return null;
    const mount = stableMount(directory);
    if (!mount) return null;
    return {
        boot:fs.readFileSync('/proc/sys/kernel/random/boot_id','utf8').trim(),
        mount, ctime:stat.ctime.getTime(), owner:stat.uid, group:stat.gid, mode:stat.mode,
        packageHash:crypto.createHash('sha256').update(fs.readFileSync(file)).digest('hex')
    };
}

function matches(request, stat, observed) {
    if (!stat.isDirectory() || stat.ino !== request.inode || stat.mtime.getTime() !== request.mtime) return false;
    if (!request.identity) return stat.dev === request.device;
    const saved = request.identity;
    const bootId = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/i;
    return !!observed && ['mount','ctime','owner','group','mode','packageHash'].every(key => saved[key] === observed[key]) &&
        (stat.dev === request.device || (bootId.test(saved.boot) && bootId.test(observed.boot) && saved.boot !== observed.boot));
}

module.exports = {capture,matches};
