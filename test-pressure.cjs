'use strict';
const assert = require('assert');
const {pressureSummary,startupPressure} = require('./diagnostics');
const boot = '00000000-0000-4000-8000-000000000001';
const sample = {v:1,boot,pid:890,state:'complete',limit:4096,peak:325,lost:6,
    columns:['ms','fds','threads','rssKiB','availableKiB','registry','lost','suffix'],
    rows:[[16000,220,22,101000,1900000,47,0,null],[16500,106,23,105000,1920000,47,0,null],
        [17000,190,20,110000,1800000,43,4,true],[17500,325,null,null,null,41,2,false]],
    unlinks:[[17,555,'private']]};
assert.deepStrictEqual(pressureSummary(sample,boot),{
    boot,state:'complete',samples:4,startMs:16000,endMs:17500,fdLimit:4096,
    peakFds:325,peakThreads:23,peakRssKiB:110000,minAvailableKiB:1800000,
    losses:6,lossSamples:2,suffixLossSamples:1,firstLossMs:17000,lastLossMs:17500,
    fdsBeforeLoss:106,fdsAtLoss:190,peakFdsBeforeLoss:220
});
const partial = Object.assign({},sample,{rows:[[16000,220,null,null,null,47,0,null]],
    lost:0,peak:220,limit:null,state:'interrupted'});
const clean = pressureSummary(partial,boot);
assert.strictEqual(clean.firstLossMs,null);
assert.strictEqual(clean.peakThreads,null);
assert.strictEqual(clean.fdLimit,null);
assert.strictEqual(pressureSummary(sample,'wrong'),null);
assert.strictEqual(startupPressure('../pressure-last-drop'),null);
for (const mutate of [
    x=>x.v++, x=>x.state='unexpected', x=>x.lost++, x=>x.peak++, x=>x.columns.reverse(),
    x=>x.rows=[], x=>x.rows=Array(121).fill(partial.rows[0]), x=>x.rows[1].pop(),
    x=>x.rows[2][0]=10, x=>x.rows[2][1]=-1, x=>x.rows[2][3]='private',
    x=>x.rows[2][7]='private', x=>x.rows[1][5]=1, x=>x.rows[0][6]=1
]) {
    const invalid = JSON.parse(JSON.stringify(sample));
    mutate(invalid);
    assert.strictEqual(pressureSummary(invalid,boot),null);
}
console.log('PASS startup sampler aggregation, missing readings, invalid inputs and redaction');
