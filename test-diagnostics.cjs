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

const {updateIncidents,refusalEvidence,bootEvidence} = require('./diagnostics');
const {slotEvidence} = require('./diagnostics');
const t = Date.parse('2026-12-20T03:00:00.000Z');
const timeline = [
    {bootId:'new',utc:new Date(t).toISOString(),event:'deploy-context',inflight:{id:'weather',privatePath:'/private'}},
    {bootId:'new',utc:new Date(t).toISOString(),event:'registry-change',app:'weather',after:null,raw:'sensitive'},
    {bootId:'other',utc:new Date(t).toISOString(),event:'registry-change',app:'weather',after:null}
];
const context = app => bootEvidence(timeline,'new',t-10,t+10,app);
assert.deepStrictEqual(context('weather'),[
    {kind:'deploy-transaction',phase:'in-flight',at:new Date(t).toISOString()},
    {kind:'registry-observation',phase:'absent',at:new Date(t).toISOString()}
]);
const heldSlot = {state:'held',home:true,quota:true};
const missingSample = {boot:'new',uptimeSec:98,registered:{}};
const original = updateIncidents([],before,missingSample,{12203:heldSlot},context);
assert.strictEqual(original.length,1);
assert.strictEqual(original[0].newUid,null);
for (const uid of [12203,12205]) {
    const restored = updateIncidents(JSON.parse(JSON.stringify(original)),missingSample,
        {boot:'next',uptimeSec:43,registered:{weather:uid}},{12203:heldSlot},()=>[]);
    assert.strictEqual(restored[0].id,original[0].id);
    assert.strictEqual(restored[0].revision,2);
    assert.strictEqual(restored[0].newUid,uid);
    assert.strictEqual(restored[0].originBoot,'new');
    assert.strictEqual(restored[0].resolvedBoot,'next');
}
assert.deepStrictEqual(refusalEvidence({ownerUid:12209,ownerGid:12210,type:'file',
    registryApps:['weather'],path:'/private',references:[{pid:8}]}),
    {ownerUid:12209,ownerGid:12210,fileType:'file',ownerRegistered:true});
assert.deepStrictEqual(slotEvidence({state:'held',homePresent:false,quotaPresent:true},[]),
    {state:'held',home:false,quota:true,registeredApps:[],classification:'quota-only'});
const reused = updateIncidents(JSON.parse(JSON.stringify(original)),missingSample,
    {boot:'next',uptimeSec:43,registered:{other:12203}},
    {12203:slotEvidence({state:'registered',homePresent:true,quotaPresent:true},['other'])},()=>[]);
assert.strictEqual(reused[0].newUid,null);
const directMove = updateIncidents([],before,{boot:'next',uptimeSec:43,registered:{weather:12205}},
    {12203:slotEvidence({state:'registered',homePresent:true,quotaPresent:true},['other'])},()=>[]);
assert.deepStrictEqual(directMove[0].resolvedOldSlot.registeredApps,['other']);
console.log('Persistent incident identity, deployment context and refusal redaction passed');
