'use strict';

const fs = require('fs');
const path = require('path');
const uidFile = '/var/opt/orphan-uid-cleaner/internet-uids';
const uplink = '/var/opt/mgu-uplink/uids.d';
const min = 59000, max = 59999;

function read(file) {
    try { return fs.readFileSync(file,'utf8'); }
    catch (error) { if (error.code !== 'ENOENT') throw error; return ''; }
}

function reserveUploader() {
    const taken = new Set();
    for (const file of ['/etc/passwd','/etc/group']) {
        for (const line of read(file).split('\n')) taken.add(Number(line.split(':')[2]));
    }
    if (fs.existsSync(uplink)) {
        for (const name of fs.readdirSync(uplink)) {
            if (name === 'orphan-uid-cleaner') continue;
            for (const uid of read(path.join(uplink,name)).split(/[\s,]+/)) taken.add(Number(uid));
        }
    }
    for (const pid of fs.readdirSync('/proc').filter(name => /^\d+$/.test(name))) {
        const ids = read('/proc/'+pid+'/status').match(/^(?:Uid|Gid):\s+[\d\s]+/gm) || [];
        for (const line of ids) for (const id of line.slice(4).trim().split(/\s+/)) taken.add(Number(id));
    }
    const base = JSON.parse(read('/usr/lib/oap-mainapp/config/base.json'));
    const ranges = [base.usableUidsAndGids].concat(Object.values(base.usableUidsAndGidsRse || {})).filter(Boolean);
    if (!ranges.length || !ranges.every(range => Number.isInteger(range.min) && Number.isInteger(range.max)))
        throw new Error('MainApp UID ranges unavailable');
    for (const uid of base.mainAppUids || []) taken.add(Number(uid));
    const free = uid => Number.isInteger(uid) && uid >= min && uid <= max && !taken.has(uid) &&
        !ranges.some(range => uid >= range.min && uid <= range.max);
    let uid = Number(read(uidFile).trim());
    if (!free(uid)) {
        for (uid = max; uid >= min && !free(uid); uid--) {}
        if (uid < min) throw new Error('No dedicated diagnostic uploader UID available');
    }
    fs.writeFileSync(uidFile+'.next',String(uid)+'\n',{mode:0o644});
    fs.renameSync(uidFile+'.next',uidFile);
}

try { reserveUploader(); }
catch (error) {
    try { fs.unlinkSync(uidFile); } catch (failure) { if (failure.code !== 'ENOENT') throw failure; }
    console.error('Diagnostic uploader unavailable: '+error.message);
}
console.log(JSON.stringify({reboot:'Restart the MGU while parked to run Orphan UID Cleaner at startup.'}));
