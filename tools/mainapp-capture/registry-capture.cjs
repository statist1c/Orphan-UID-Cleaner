'use strict';

const fs = require('fs');
const path = require('path');
const trace = '/var/opt/mgu-uid-trace/events.jsonl';
const windowMs = 30000;
const maxMessages = 80;
const maxEvents = 50;

function watchRegistry(directory, boot) {
    let identity, offset = 0, fragment = '', pending, captureTimer;
    const ring = [];
    function add(message) {
        const at = Date.now();
        ring.push({at,message});
        while (ring.length > maxMessages || at - ring[0].at > windowMs) ring.shift();
    }
    function save() {
        if (!pending) return;
        const target = path.join(directory,'incident-'+pending.index+'.json');
        fs.writeFileSync(target+'.next',JSON.stringify(pending)+'\n',{mode:0o600});
        fs.renameSync(target+'.next',target);
        pending = null;
    }
    let incident = 0;
    function event(line) {
        let row;
        try { row = JSON.parse(line); } catch (error) { return; }
        if (row.bootId !== boot || row.event !== 'registry-change' || !row.before || row.after ||
            !/^[a-zA-Z0-9_-]{1,80}$/.test(row.app) || !Number.isSafeInteger(row.before.uid)) return;
        if (!pending) {
            pending = {boot,index:incident++ % 4,at:new Date().toISOString(),events:[],
                before:ring.filter(item => Date.now()-item.at <= windowMs),after:[]};
            captureTimer = setTimeout(() => {
                pending.after = ring.filter(item => item.at >= Date.parse(pending.at));
                save();
            },8000);
        }
        if (pending.events.length < maxEvents)
            pending.events.push({app:row.app,uid:row.before.uid,at:row.utc});
    }
    function poll() {
        let fd;
        try {
            fd = fs.openSync(trace,'r');
            const stat = fs.fstatSync(fd);
            const key = stat.dev+':'+stat.ino;
            if (identity === undefined) offset = Math.max(0,stat.size-256*1024);
            else if (identity !== key || stat.size < offset) { offset = 0; fragment = ''; }
            identity = key;
            const size = Math.min(256*1024,stat.size-offset);
            if (!size) return;
            const chunk = Buffer.alloc(size);
            const bytes = fs.readSync(fd,chunk,0,size,offset);
            offset += bytes;
            const lines = (fragment+chunk.toString('utf8',0,bytes)).split('\n');
            fragment = lines.pop().slice(-16384);
            lines.forEach(event);
        } catch (error) {
            if (error.code !== 'ENOENT') console.error('Registry capture: '+error.code);
        } finally { if (fd !== undefined) fs.closeSync(fd); }
    }
    poll();
    const timer = setInterval(poll,1000);
    return {add,close() { clearInterval(timer); clearTimeout(captureTimer); save(); }};
}

module.exports = {watchRegistry};
