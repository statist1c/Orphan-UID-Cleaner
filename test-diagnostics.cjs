'use strict';

const assert = require('assert');
const {changes, registryTransitions, slotEvents, captureOutcome} = require('./diagnostics');

const before = {boot:'old',at:1000,held:[12204,12205],homes:{},registered:{weather:12203},
    states:{12203:'registered',12204:'held',12205:'held'}};
const after = {boot:'new',at:3000,held:[],homes:{},registered:{other:12203},
    states:{12203:'registered',12204:'free',12205:'free'}};
assert.strictEqual(Object.values(before.states).filter(state => state === 'free').length,0);
assert.deepStrictEqual(changes(before,after),[]);
const releases = [{uid:12204,boot:'new',at:new Date(2000).toISOString()},
    {uid:12205,boot:'old',at:new Date(500).toISOString()}];
assert.deepStrictEqual(slotEvents(before,after,releases),[
    {uid:12203,from:'registered',to:'registered',kind:'registered-reuse'},
    {uid:12204,from:'held',to:'free',kind:'cleaner-release-observed'},
    {uid:12205,from:'held',to:'free',kind:'free-origin-unknown'}
]);
assert.deepStrictEqual(slotEvents(null,after,releases),[]);

const missing = registryTransitions(before.registered,{}, {},10,'old');
assert.strictEqual(missing.weather.newUid,null);
assert.strictEqual(missing.weather.originBoot,'old');
for (const uid of [12203,12205]) {
    const restored = registryTransitions({}, {weather:uid},missing,20,'new');
    assert.strictEqual(restored.weather.newUid,uid);
    assert.strictEqual(restored.weather.originBoot,'old');
}
assert.strictEqual(captureOutcome({state:'finished',bytes:0}),'no-dlt-bytes');
assert.strictEqual(captureOutcome({state:'finished',bytes:0,lastExit:1}),'receiver-failed');
assert.strictEqual(captureOutcome({state:'finished',bytes:30,oa01Messages:0}),'dlt-without-oa01');
assert.strictEqual(captureOutcome({state:'finished',bytes:30,oa01Messages:1}),'oa01-no-startup-match');
assert.strictEqual(captureOutcome({state:'finished',retainedBytes:20}),'startup-error-matched');
assert.strictEqual(captureOutcome({state:'finished',interrupted:true}),'interrupted');
console.log('Inventory recovery, registry transitions, UID reuse and capture outcomes passed');
