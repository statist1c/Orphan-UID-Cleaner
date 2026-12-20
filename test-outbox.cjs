'use strict';

// Run in a disposable Linux container. The test owns the Cleaner state directory.
const assert = require('assert');
const fs = require('fs');
const path = require('path');
const cp = require('child_process');
const {Writable} = require('stream');
const root = '/var/opt/orphan-uid-cleaner';
const outbox = path.join(root,'recovery','telemetry-outbox');
const boot1 = '00000000-0000-4000-8000-000000000001';
const boot2 = '00000000-0000-4000-8000-000000000002';
let boot = boot1, uptime = 10, online = false, rejectReport = false;
const received = [];

fs.mkdirSync(root,{recursive:true});
fs.writeFileSync(path.join(root,'internet-uids'),'59000');
const read = fs.readFileSync;
fs.readFileSync = function (file,...args) {
    if (file === '/proc/sys/kernel/random/boot_id') return boot;
    if (file === '/proc/uptime') return String(uptime);
    return read.call(fs,file,...args);
};
cp.execFile = function (command,args,options,done) {
    const stdin = new Writable({write(chunk,encoding,next) {
        if (online && !rejectReport) received.push(JSON.parse(chunk.toString()));
        next();
    }});
    stdin.on('finish',() => done(rejectReport ? Object.assign(Error('rejected'),{code:65})
        : online ? null : Error('simulated outage')));
    return {stdin};
};
const snapshot = slot => ({registry:new Map(),slots:[{uid:12203,state:slot}]});
const load = () => {
    delete require.cache[require.resolve('./diagnostics')];
    return require('./diagnostics');
};

(async () => {
    let diagnostics = load();
    await diagnostics.collect(snapshot('held'));
    await assert.rejects(diagnostics.collect(snapshot('free')),/delivery failed/);
    assert.deepStrictEqual(fs.readdirSync(outbox),[boot1+'-initial.json']);
    await assert.rejects(diagnostics.collect(snapshot('free')),/delivery failed/);
    assert.strictEqual(fs.readdirSync(outbox).length,1);
    const journal = path.join(root,'recovery','release-events');
    fs.mkdirSync(journal);
    fs.writeFileSync(path.join(journal,'12204-a1B2c3.json'),JSON.stringify({
        id:'12204-a1B2c3',uid:12204,app:'weather',boot:boot1,originBoot:boot1,
        at:new Date().toISOString(),recovered:false
    }));
    boot = boot2;
    online = true;
    diagnostics = load();
    await diagnostics.collect(snapshot('held'));
    assert.strictEqual(received[0].reportId,boot1+'-initial');
    assert.strictEqual(received[0].slotEvents[0].kind,'free-origin-unknown');
    await diagnostics.collect(snapshot('held'));
    assert.strictEqual(received[1].reportId,boot2+'-initial');
    assert.strictEqual(received[1].releaseAccounting.perReport,1);
    assert.strictEqual(received[1].releaseAccounting.bootTotal,0);
    assert.strictEqual(received[1].releaseAccounting.events[0].boot,boot1);
    uptime = 620;
    await diagnostics.collect(snapshot('free'));
    assert.strictEqual(received[2].reportId,boot2+'-follow-up');
    assert.strictEqual(received[2].releaseAccounting.perReport,0);
    await diagnostics.collect(snapshot('free'));
    assert.strictEqual(received.length,3);
    assert.deepStrictEqual(fs.readdirSync(outbox),[]);
    boot = '00000000-0000-4000-8000-000000000003';
    rejectReport = true;
    await diagnostics.collect(snapshot('held'));
    assert.deepStrictEqual(fs.readdirSync(outbox),[]);
    assert.deepStrictEqual(fs.readdirSync(path.join(root,'recovery','telemetry-rejected')),[boot+'-initial.json']);
    boot = '00000000-0000-4000-8000-000000000004';
    rejectReport = false;
    await diagnostics.collect(snapshot('free'));
    assert.strictEqual(received[3].reportId,boot+'-initial');
    uptime += 700;
    const registered = {registry:new Map([['weather',12203]]),
        slots:[{uid:12203,state:'registered',homePresent:true,quotaPresent:true}]};
    await diagnostics.collect(registered);
    assert.strictEqual(received[4].phase,'follow-up');
    online = false;
    uptime += 60;
    await assert.rejects(diagnostics.collect(snapshot('held')),/delivery failed/);
    assert.strictEqual(fs.readdirSync(outbox).length,1);
    boot = '00000000-0000-4000-8000-000000000005';
    uptime = 10;
    online = true;
    diagnostics = load();
    await diagnostics.collect(registered);
    assert.strictEqual(received[5].phase,'incident');
    assert.strictEqual(received[5].incident.newUid,null);
    await diagnostics.collect(registered);
    uptime = 710;
    await diagnostics.collect(registered);
    await diagnostics.collect(registered);
    const resolved = received.find(report => report.incident && report.incident.revision === 2);
    assert(resolved);
    assert.strictEqual(resolved.incident.id,received[5].incident.id);
    assert.strictEqual(resolved.incident.newUid,12203);
    console.log('Outbox survived failure and module restart; initial and follow-up were delivered once');
})().catch(error => {
    console.error(error);
    process.exitCode = 1;
});
