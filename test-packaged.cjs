'use strict';
const fs = require('fs'), assert = require('assert'), path = require('path'), cp = require('child_process');
const original = cp.execFileSync;
const root = '/var/opt/public/oap';
const storage = '/var/opt/orphan-uid-cleaner/recovery';
const mode = process.argv[2] || 'success';
let inject = true;
const base = '/usr/lib/oap-mainapp/config';
const manager = root+'/oap_12201';
const state = new Map();
const newest = 12208;
const blocked = 12204;
const events = [];
let quotaReadsAfterClear = 0;
const companion = ['companion','companion-live','companion-interrupt'].includes(mode);
const appName = companion ? 'trigger_service' : 'x_call';
const home = uid => root+'/oap_'+uid;
const profile = '/var/opt/personal/test/oap';
const profileHome = uid => profile+'/oap_'+uid;
const hasProfile = ['profiles','profile-interrupt','counterpart-moved'].includes(mode);
const create = p => fs.mkdirSync(p,{recursive:true});
create(manager+'/data/apps');create(manager+'/security');create(base);create(path.dirname(storage));
fs.writeFileSync(manager+'/security/uids.txt','');
fs.writeFileSync(manager+'/data/apps/'+appName+'.json', '{"userId":12203}');
fs.writeFileSync(base+'/base.json','{"usableUidsAndGids":{"min":12203,"max":12450}}');
for (let uid=12203;uid<=newest;uid++) {
    create(home(uid)+'/source');
    fs.writeFileSync(home(uid)+'/source/package.json', JSON.stringify({name:appName,version:'1'}));
    fs.chownSync(home(uid)+'/source/package.json',uid,uid);
    fs.symlinkSync('/usr/lib/certmgr.node', home(uid)+'/source/certmgr.node');
    fs.utimesSync(home(uid),uid,uid);
    state.set(uid,[4,100,100,1,0,0]);
}
if(mode==='outside') state.get(blocked)[3]++;
if(hasProfile) {
    for(let uid=12204;uid<=newest;uid++) {
        create(profileHome(uid));
        fs.chownSync(profileHome(uid),uid,uid);
        state.get(uid)[3]++;
    }
}
if (mode === 'cross' || mode === 'cross-live') {
    for (const uid of [12209,12210]) {
        create(home(uid)+'/source');
        fs.writeFileSync(home(uid)+'/source/package.json', '{"name":"trigger_service","version":"1"}');
        state.set(uid,[4,100,100,1,0,0]);
    }
    fs.writeFileSync(manager+'/data/apps/trigger_service.json','{"userId":12210}');
    if (mode === 'cross-live') fs.writeFileSync(manager+'/data/apps/another.json','{"userId":12209}');
    const share=home(12204)+'/share/trigger_service';
    create(share);
    const file=share+'/persist_cbsTrigger.json';
    fs.writeFileSync(file,'{}');
    fs.chownSync(file,12209,12209);
    fs.utimesSync(home(12204),12204,12204);
}
if (mode === 'large' || mode === 'oversize') {
    const data=Buffer.alloc(10*1024*1024,65);
    for(let n=0;n<(mode==='oversize'?20:11);n++) fs.writeFileSync(home(12204)+'/source/Function Test '+n+'.json', data);
    fs.utimesSync(home(12204),12204,12204);
}
if(mode==='owner-diagnostic') {
    const directory=home(blocked)+'/share/countlyFiles';
    create(directory);
    const file=directory+'/events.json';
    fs.writeFileSync(file,'{}');
    fs.chownSync(file,12000,12000);
    fs.utimesSync(home(blocked),blocked,blocked);
}
const companionFile = home(12209)+'/share/trigger_service/persist_cbsTrigger.json';
if (companion) {
    for (const uid of [12209,12210]) {
        create(home(uid)+'/source');
        fs.writeFileSync(home(uid)+'/source/package.json','{"name":"ts_servicecall","version":"1"}');
        state.set(uid,[4,100,100,1,0,0]);
    }
    fs.writeFileSync(manager+'/data/apps/ts_servicecall.json','{"userId":12210}');
    if (mode==='companion-live') fs.writeFileSync(manager+'/data/apps/other.json','{"userId":12209}');
    create(path.dirname(companionFile));
    fs.writeFileSync(companionFile,'{}');
    fs.chownSync(companionFile,12204,12204);
    state.get(12204)[3]++;
}
const defaultNow=Date.now;
if(mode==='budget') {
    let calls=0;
    Date.now=()=>++calls<3?0:46000;
}
cp.execFileSync = (file,args,options) => {
    if(file==='df' && mode==='lowspace') return 'Filesystem 1024-blocks Used Available Capacity Mounted on\nfixture 100 99 1 99% /var/opt\n';
    if(file==='/bin/systemctl') return mode==='active'?'ActiveState=active\n':'ActiveState=inactive\n';
    if(file==='/bin/sleep' && ['quota-delayed','quota-stalled'].includes(mode)) return Buffer.alloc(0);
    if(file==='/usr/sbin/repquota') {
        if (mode === 'quota-delayed' && events.includes(blocked) && ++quotaReadsAfterClear === 2)
            state.set(blocked,[4,0,0,1,0,0]);
        return 'Block limits\n'+Array.from(state).filter(([uid]) =>
            fs.existsSync(home(uid))||fs.readdirSync(root).some(n=>n.startsWith('.'+uid+'-'))||mode==='outside'&&uid===blocked
        ).map(([uid,q])=>'#'+uid+' -- '+q.join(' ')).join('\n');
    }
    if(file==='/usr/sbin/setquota') {
        const uid=Number(args[1]);
        assert(!fs.existsSync(home(uid)));
        assert(fs.readdirSync(root).some(n=>n.startsWith('.'+uid+'-')));
        const backup=fs.readdirSync(storage).find(n=>n.startsWith(uid+'-'));
        assert(fs.existsSync(path.join(storage,backup,'manifest.json')));
        if(inject && ['interrupt','reassigned','partial','profile-interrupt','companion-interrupt','counterpart-moved'].includes(mode)) throw Error('Injected quota failure after staging');
        events.push(uid);
        if (uid === blocked && ['quota-delayed','quota-stalled'].includes(mode)) return Buffer.alloc(0);
        state.set(uid,[4,0,0,hasProfile || (companion && uid===12204) ? 2 : 1,0,0]);
        return Buffer.alloc(0);
    }
    if(file==='tar') {
        const output=original('bsdtar',args,options);
        if(mode==='archive' && args[0]==='-xf') {
            const extracted=path.join(args[3], 'var/opt/public/oap');
            fs.writeFileSync(path.join(extracted, fs.readdirSync(extracted)[0], 'source/package.json'), 'corrupt');
        }
        return output;
    }
    return original(file,args,options);
};
const source='/tmp/package/files';
const {cleanupPlans}=require(source+'/cleaner');
const worker=require(source+'/boot-cleanup');
function inventory() {
    return { registry:new Map([[appName,12203]]), rows:Array.from(state).filter(([uid])=>uid<=newest&&fs.existsSync(home(uid))).map(([uid])=>({
        uid,name:appName,native:true,registered:uid===12203,held:true,version:'1',mtime:fs.statSync(home(uid)).mtime.getTime()
    })) };
}
const plans=()=>cleanupPlans(inventory(),2);
if(mode==='statuses') {
    const {summarize}=require(source+'/cleaner');
    const snapshot=inventory();
    snapshot.slots=snapshot.rows.map(row=>({uid:row.uid,name:row.name,version:row.version,mtime:row.mtime,state:row.registered?'registered':'held'}));
    const batch=cleanupPlans(snapshot);
    batch[0].review = [batch[0].review[0], Object.assign({},batch[0].review[1],{deferred:true,deferReason:'quota mismatch'})];
    const report=summarize(snapshot,[],batch,new Map([[12206,'test skip']]));
    assert.deepStrictEqual(report.apps[0].statuses.map(row=>row.status),
        ['queued','deferred','skipped','outside-queue','newest-kept']);
    assert.equal(report.apps[0].ready,1);
    assert.equal(report.apps[0].deferred,1);
    assert.equal(report.apps[0].registeredVersion,'1');
    assert.equal(report.apps[0].statuses[0].version,'1');
    const next=summarize(snapshot,[],batch,new Map(),report);
    assert.equal(next.apps[0].statuses[2].reason,'test skip');
    assert.equal(next.apps[0].statuses[2].reasonFromCurrentRun,false);
    snapshot.slots.find(row=>row.uid===12206).mtime++;
    const changed=summarize(snapshot,[],batch,new Map(),report);
    assert.equal(changed.apps[0].statuses[2].status,'outside-queue');
    console.log('PASS statuses');
    process.exit(0);
}
if(mode==='report') {
    const {summarize,inspectOwnership}=require(source+'/cleaner');
    const before={slots:[{uid:12203,state:'registered'},{uid:12204,state:'held',name:'x_call'},
        {uid:12205,state:'held'},{uid:12206,state:'free'}]};
    const after={slots:[{uid:12203,state:'registered'},{uid:12204,state:'free'},
        {uid:12205,state:'held'},{uid:12208,state:'held',name:'x_call'}]};
    const spec={before:summarize(before).totals,after:released=>summarize(after,released)};
    assert(inspectOwnership(12204).paths.includes('var/opt/public/oap/oap_12204/source/package.json'));
    const result=worker.run(cleanupPlans(inventory()),plans,spec);
    assert.deepStrictEqual(result.map(row=>row.uid),[12204,12205,12206,12207]);
    const file=storage+'/uid-report.json';
    const report=JSON.parse(fs.readFileSync(file,'utf8'));
    assert.deepStrictEqual(report.before,{free:1,held:2,registered:1});
    assert.equal(report.run.stopReason,'queue-drained');
    assert.equal(report.run.timedReleases,4);
    assert(Number.isFinite(report.run.averageMs.backupMs));
    assert.deepStrictEqual(report.apps.find(group=>group.app==='x_call').orphaned,[12208]);
    assert.deepStrictEqual(report.apps.find(group=>group.app==='x_call').released,[12204,12205,12206,12207]);
    assert.deepStrictEqual(report.apps.find(group=>group.app===null).orphaned,[12205]);
    const events=fs.readFileSync(storage+'/cleanup.jsonl','utf8').trim().split('\n').map(JSON.parse);
    assert(events.some(row=>row.event==='timing' && Number.isFinite(row.phases.backupMs)));
    worker.run([],plans,spec);
    assert.deepStrictEqual(JSON.parse(fs.readFileSync(file+'.previous','utf8')),report);
    const shared = '/var/opt/mgu-cleaner-status/status.json';
    const projection = JSON.parse(fs.readFileSync(shared,'utf8'));
    assert.equal(projection.schema,1);
    assert.deepStrictEqual(projection.counts,report.after);
    assert(projection.history.some(run => run.apps.some(app => app.uids.includes(12204))));
    assert.equal(fs.statSync(shared).mode & 0o077,0);
    assert(!JSON.stringify(projection).includes('/var/opt/'));
    console.log('PASS report');
    process.exit(0);
}
if(mode==='priority') {
    state.get(blocked)[3]++;
    create(storage);
    const batch=cleanupPlans(inventory());
    batch[0].review[0].deferred=true;
    fs.writeFileSync(storage+'/pending.json',JSON.stringify(batch));
    assert.deepStrictEqual(worker.run(batch,plans).map(row=>row.uid),[12205,12206,12207]);
    const entries=fs.readFileSync(storage+'/cleanup.jsonl','utf8').trim().split('\n').map(JSON.parse);
    assert(entries.findIndex(row=>row.event==='released')<entries.findIndex(row=>row.event==='skipped'));
    assert(entries.some(row=>row.event==='skipped' && row.reason.includes('quota=2, archived=1')));
    console.log('PASS priority');
    process.exit(0);
}
if (mode === 'manual-batch' || mode === 'manual-cross-boot') {
    const shared = '/var/opt/mgu-cleaner-status';
    const queue = shared+'/manual-queue';
    create(queue);
    fs.writeFileSync(shared+'/automatic-off','');
    const request = uid => {
        const stat = fs.lstatSync(home(uid));
        return {uid,app:appName,activeUid:12203,mtime:stat.mtime.getTime(),device:stat.dev,inode:stat.ino};
    };
    if (mode === 'manual-cross-boot') {
        const identity = require(source+'/manual-identity');
        const queued = [blocked,blocked+1,blocked+2].map(uid=> {
            const row = request(uid);
            row.identity = identity.capture(home(uid),fs.lstatSync(home(uid)));
            row.device = -1;
            if (uid !== blocked+1) row.identity.boot = '00000000-0000-4000-8000-000000000001';
            return row;
        });
        fs.writeFileSync(home(blocked+2)+'/source/package.json',JSON.stringify({name:appName,version:'2'}));
        fs.writeFileSync(queue+'/1797170000000-0000000000000001.json',JSON.stringify(queued));
        assert.deepStrictEqual(worker.run(cleanupPlans(inventory()),plans).map(row=>row.uid),[blocked]);
        assert(fs.existsSync(home(blocked+1)) && fs.existsSync(home(blocked+2)));
        assert.deepStrictEqual(fs.readdirSync(queue),[]);
        console.log('PASS manual-cross-boot');
        process.exit(0);
    }
    fs.writeFileSync(queue+'/1797170000000-0000000000000001.json',JSON.stringify([request(blocked)]));
    fs.writeFileSync(queue+'/1797170000001-0000000000000002.json',JSON.stringify([
        Object.assign(request(blocked+1),{inode:-1}),request(blocked+2)
    ]));
    assert.deepStrictEqual(worker.run(cleanupPlans(inventory()),plans).map(row => row.uid),[blocked,blocked+2]);
    assert(fs.existsSync(home(newest)) && fs.existsSync(home(blocked+1)));
    assert.deepStrictEqual(fs.readdirSync(queue),[]);
    console.log('PASS manual-batch');
    process.exit(0);
}
if(mode==='manual-recovery') {
    const shared = '/var/opt/mgu-cleaner-status';
    create(shared);
    fs.writeFileSync(shared+'/automatic-off','');
    const chosen = fs.lstatSync(home(blocked));
    const request = {uid:blocked,app:appName,activeUid:12203,mtime:chosen.mtime.getTime(),
        device:chosen.dev,inode:chosen.ino};
    const queue = shared+'/manual-request.json';
    fs.writeFileSync(queue,JSON.stringify(Object.assign({},request,{inode:chosen.ino+1})));
    assert.deepStrictEqual(worker.run(cleanupPlans(inventory()),plans),[]);
    assert(fs.existsSync(home(blocked)));
    fs.writeFileSync(queue,JSON.stringify(request));
    assert.deepStrictEqual(worker.run(cleanupPlans(inventory()),plans).map(row=>row.uid),[blocked]);
    assert(fs.existsSync(home(newest)) && fs.existsSync(home(blocked+1)));
    assert(!fs.existsSync(queue));
    assert(fs.readdirSync(storage).some(name=>name.startsWith(blocked+'-') &&
        fs.existsSync(storage+'/'+name+'/released')));
    console.log('PASS manual-recovery');
    process.exit(0);
}
if(mode==='automatic-off') {
    const shared = '/var/opt/mgu-cleaner-status';
    create(shared);
    fs.writeFileSync(shared+'/automatic-off','');
    assert.deepStrictEqual(worker.run(cleanupPlans(inventory()),plans),[]);
    assert(fs.existsSync(home(blocked)));
    assert(fs.readFileSync(storage+'/cleanup.jsonl','utf8').includes('automatic-off'));
    fs.unlinkSync(shared+'/automatic-off');
    assert.deepStrictEqual(worker.run(cleanupPlans(inventory()),plans).map(row=>row.uid),
        [12204,12205,12206,12207]);
    console.log('PASS automatic-off');
    process.exit(0);
}
if(mode==='logs') {
    create(storage);
    const previous=storage+'/cleanup.jsonl.previous', current=storage+'/cleanup.jsonl';
    fs.writeFileSync(previous,'expired log');
    fs.utimesSync(previous,1,1);
    fs.writeFileSync(current,'L'.repeat(256*1024));
    worker.run([],plans);
    assert.strictEqual(fs.statSync(previous).size,256*1024);
    assert(fs.statSync(current).size<4096);
    fs.utimesSync(previous,1,1);
    fs.utimesSync(current,1,1);
    worker.run([],plans);
    assert(!fs.existsSync(previous));
    assert(fs.statSync(current).size<4096);
    console.log('PASS logs');
    process.exit(0);
}
if (mode === 'quota-delayed' || mode === 'quota-stalled') {
    if (mode === 'quota-stalled') {
        assert.throws(()=>worker.run(cleanupPlans(inventory()),plans),/Quota did not clear/);
        const transaction = JSON.parse(fs.readFileSync(storage+'/transaction.json','utf8'));
        assert.strictEqual(transaction.uid,blocked);
        assert(fs.existsSync(root+'/.'+transaction.directory+'-retired/source/package.json'));
        assert(fs.existsSync(storage+'/'+transaction.directory+'/home.tgz'));
        assert(!fs.existsSync(storage+'/'+transaction.directory+'/released'));
    } else {
        assert.deepStrictEqual(worker.run(cleanupPlans(inventory()),plans).map(row=>row.uid),[12204,12205,12206,12207]);
    }
    const checks = fs.readFileSync(storage+'/cleanup.jsonl','utf8').trim().split('\n').map(JSON.parse)
        .filter(row=>row.event==='quota-clear-check' && row.uid===blocked);
    assert.deepStrictEqual(checks.map(row=>row.passed),mode==='quota-delayed' ? [false,true] : [false,false,false]);
    assert.strictEqual(events.filter(uid=>uid===blocked).length,1);
    console.log('PASS '+mode);
    process.exit(0);
}
if (mode === 'counterpart-moved') {
    assert.throws(()=>worker.run(cleanupPlans(inventory()),plans),/Injected quota failure/);
    inject=false;
    const transaction = JSON.parse(fs.readFileSync(storage+'/transaction.json'));
    const retired = root+'/.'+transaction.directory+'-retired';
    const retiredProfile = profile+'/.'+transaction.directory+'-1-retired';
    fs.writeFileSync(manager+'/data/apps/'+appName+'.json',JSON.stringify({userId:newest}));
    const updatedPlans = () => {
        const fixture = inventory();
        fixture.registry.set(appName,newest);
        fixture.rows.forEach(row => { row.registered = row.uid === newest; });
        return cleanupPlans(fixture,2);
    };
    const queue = '/var/opt/mgu-cleaner-status/manual-queue';
    create(queue);
    fs.writeFileSync(path.dirname(queue)+'/automatic-off','');
    const enqueue = uid => {
        const stat = fs.lstatSync(home(uid));
        fs.writeFileSync(queue+'/1797170000000-0000000000000001.json',JSON.stringify([
            {uid,app:appName,activeUid:newest,mtime:stat.mtime.getTime(),device:stat.dev,inode:stat.ino}
        ]));
    };
    for (const uid of [12205,12206]) {
        enqueue(uid);
        assert.deepStrictEqual(worker.run([],updatedPlans).map(row=>row.uid),[uid]);
        assert.deepStrictEqual(fs.readdirSync(queue),[]);
        assert(fs.existsSync(retired) && fs.existsSync(retiredProfile));
    }
    assert(!fs.existsSync(storage+'/transaction.json'));
    assert(fs.existsSync(storage+'/'+transaction.directory+'/paused-transaction.json'));
    assert(fs.existsSync(storage+'/'+transaction.directory+'/home.tgz'));
    assert(!fs.existsSync(storage+'/'+transaction.directory+'/released'));
    assert(!events.includes(blocked));
    console.log('PASS counterpart-moved');
    process.exit(0);
}
if(['interrupt','reassigned','partial','profile-interrupt','companion-interrupt'].includes(mode)) {
    assert.throws(()=>worker.run(cleanupPlans(inventory()),plans),/Injected quota failure/);

    const dir=fs.readdirSync(storage).find(n=>n.startsWith(blocked+'-'));
    assert(fs.existsSync(storage+'/'+dir+'/home.tgz'));
    assert(!fs.existsSync(storage+'/'+dir+'/released'));
    assert(fs.readdirSync(root).some(n=>n.startsWith('.'+blocked+'-')));
    inject=false;
    if(mode==='reassigned') {
        fs.writeFileSync(manager+'/data/apps/other.json', '{"userId":12204}');
        assert.throws(()=>worker.run([],plans),/UID registered/);
        assert.strictEqual(events.length,0);
    } else {
        if(mode==='partial') {
            const retired=fs.readdirSync(root).find(n=>n.startsWith('.'+blocked+'-'));
            fs.unlinkSync(root+'/'+retired+'/source/package.json');
            state.delete(blocked);
        }
        assert.deepStrictEqual(worker.run([],plans).map(row=>row.uid),[12204,12205,12206,12207]);
        assert(!fs.existsSync(storage+'/transaction.json'));
        const records = fs.readFileSync(storage+'/cleanup.jsonl','utf8').trim().split('\n').map(JSON.parse);
        const resume = records.find(row => row.event === 'transaction-resume');
        const release = records.find(row => row.event === 'resumed-and-released');
        const attempt = records.find(row => row.event === 'attempting' && row.uid === resume.uid);
        assert.equal(attempt.queueSource, 'current-scan');
        assert.equal(resume.originBoot, attempt.boot);
        assert.equal(resume.originRunId, attempt.runId);
        assert.notEqual(resume.runId, attempt.runId);
        assert.equal(release.runId, resume.runId);
        assert.equal(release.source, 'orphan-uid-cleaner');
        assert(records.some(row => row.event === 'queue-loaded' && row.runId === resume.runId &&
            row.groups.some(group => group.source === 'carried-over')));
    }

} else {
    const result=worker.run(cleanupPlans(inventory()),plans).map(row=>row.uid);
    const expected=['success','profiles','cross','large','companion'].includes(mode)?[12204,12205,12206,12207]:['outside','cross-live','owner-diagnostic','companion-live','oversize'].includes(mode)?[12205,12206,12207]:mode==='budget'?result:[];
    assert.deepStrictEqual(result,expected);
    assert.deepStrictEqual(events,expected);
    if(mode==='budget') {
        Date.now=defaultNow;
        assert(fs.readFileSync(storage+'/cleanup.jsonl','utf8').includes('time-budget'));
        assert(JSON.parse(fs.readFileSync(storage+'/pending.json','utf8'))[0].review.length>0);
        const first=events.slice();
        worker.run([],plans);
        assert(events.length>first.length);
        assert.strictEqual(new Set(events).size,events.length);
    }
    if(mode==='owner-diagnostic') {
        const events=fs.readFileSync(storage+'/cleanup.jsonl','utf8').trim().split('\n').map(JSON.parse);
        const diagnostic=events.find(row=>row.event==='ownership-diagnostic');
        assert.equal(diagnostic.ownerUid,12000);
        assert.equal(diagnostic.relative,'share/countlyFiles/events.json');
        assert(Array.isArray(diagnostic.references));
        assert(Array.isArray(diagnostic.incompleteReasons));
        assert.equal(diagnostic.quota.state,'row-missing');
        assert.deepStrictEqual(worker.retryOwnershipDiagnostics(() => false), []);
        const manualAt = new Date().toISOString();
        fs.appendFileSync(storage+'/cleanup.jsonl',JSON.stringify({event:'manual-skipped',
            uid:blocked,at:manualAt,reason:'Unexpected owner UID 12000'})+'\n');
        const retries = worker.retryOwnershipDiagnostics(uid => uid === blocked);
        assert.equal(JSON.parse(fs.readFileSync(storage+'/manual-followup-'+blocked+'.json','utf8')).attemptAt,manualAt);
        assert.equal(retries.length,1);
        assert.equal(retries[0].diagnostics[0].ownerUid,12000);
        const {logOwnershipRetry} = require(source+'/cleaner');
        const captured = cp.spawnSync(process.execPath, ['-e',
            'require(' + JSON.stringify(source + '/cleaner') + ').logOwnershipRetry(() => [])'
        ], {stdio:['ignore','ignore','pipe'], encoding:'utf8'});
        assert.strictEqual(captured.status, 0);
        assert.deepStrictEqual(JSON.parse(captured.stderr), {
            event:'ownership-diagnostic-retry-summary', status:'no-eligible-cases', checked:0
        });
        const journal = [];
        const write = line => journal.push(JSON.parse(line));
        logOwnershipRetry(() => worker.retryOwnershipDiagnostics(() => false), write);
        logOwnershipRetry(() => retries, write);
        logOwnershipRetry(() => { throw Object.assign(new Error('inventory unavailable'), {code:'EIO'}); }, write);
        assert.deepStrictEqual(journal, [
            {event:'ownership-diagnostic-retry-summary', status:'no-eligible-cases', checked:0},
            {event:'ownership-diagnostic-retry', report:retries[0]},
            {event:'ownership-diagnostic-retry-summary', status:'completed', checked:1},
            {event:'ownership-diagnostic-retry-summary', status:'failed', reason:'EIO'}
        ]);
        assert.equal(retries[0].diagnostics[0].quota.state,'row-missing');
        assert.deepStrictEqual(retries[0].diagnostics[0].filename, {basename:'events.json', literal:true});
        assert.equal(diagnostic.processScan.maxFds,3000);
        assert.equal(diagnostic.processScan.maxMs,1000);
        assert.equal(retries[0].diagnostics[0].processScan.maxFds,10000);
        assert.equal(retries[0].diagnostics[0].processScan.maxMs,2500);
        const unusual = home(blocked)+'/share/countlyFiles/[object Promise]';
        const downloads = home(blocked)+'/share/downloads';
        create(downloads+'/nested');
        fs.writeFileSync(downloads+'/nested/cache.json','{}');
        fs.writeFileSync(downloads+'/[object Promise]','test');
        fs.chownSync(downloads+'/[object Promise]',12000,12000);
        fs.symlinkSync('/etc',downloads+'/external');
        const listing = worker.inspectUnexpectedOwners(blocked,1).downloads[0];
        assert.equal(listing.entries.find(row => row.path === '[object Promise]').uid,12000);
        assert.equal(listing.entries.find(row => row.path === 'nested/cache.json').bytes,2);
        assert.equal(listing.entries.find(row => row.path === 'external').type,'symlink');
        assert(!listing.entries.some(row => row.path.startsWith('external/')));
        assert.equal(listing.truncated,false);
        fs.unlinkSync(downloads+'/[object Promise]');
        fs.renameSync(home(blocked)+'/share/countlyFiles/events.json', unusual);
        assert.deepStrictEqual(worker.inspectUnexpectedOwners(blocked).diagnostics[0].filename,
            {basename:'[object Promise]', literal:true});
        fs.renameSync(unusual, home(blocked)+'/share/countlyFiles/events.json');
        assert(fs.existsSync(home(blocked)+'/share/countlyFiles/events.json'));
        assert(state.has(blocked));
        const liveCheck = worker.inspectUnexpectedOwners(blocked);
    assert.equal(liveCheck.diagnostics[0].ownerUid,12000);
    assert.equal(liveCheck.diagnostics[0].relative,'share/countlyFiles/events.json');
    assert(fs.existsSync(home(blocked)));
    }
    if(mode==='large' || mode==='oversize') {
        const log=fs.readFileSync(storage+'/cleanup.jsonl','utf8');
        assert(log.includes(mode==='large' ? '"bytes":115343' : 'Home exceeds backup size limit: at least'));
        assert.equal(fs.existsSync(home(blocked)),mode==='oversize');
    }
    if(mode==='lowspace') {
        assert(!fs.readdirSync(storage).some(n=>/^\d+-/.test(n)));
        assert(fs.readFileSync(storage+'/cleanup.jsonl','utf8').includes('Insufficient verified free space'));
    }
    if(expected.length) {
        const archives=fs.readdirSync(storage).filter(n=>/^\d+-/.test(n));
        assert.strictEqual(archives.length,1);
        assert(archives[0].startsWith('12207-'));
    }
}
assert(fs.existsSync(home(12203)));
assert(fs.existsSync(home(newest)));
if (companion) {
    assert(fs.existsSync(home(12209)+'/source/package.json'));
    assert.equal(fs.existsSync(companionFile),mode==='companion-live');
    assert(!events.includes(12209));
}
if(mode==='cross'||mode==='cross-live') {assert(fs.existsSync(home(12209)));assert(!events.includes(12209));}
if(hasProfile) {
    assert(fs.existsSync(profileHome(newest)));
    assert(!fs.existsSync(profileHome(12204)));
}
assert.strictEqual(fs.readlinkSync(home(newest)+'/source/certmgr.node'),'/usr/lib/certmgr.node');
if (mode === 'success') {
    const journal = path.join(storage,'release-events');
    const records = fs.readdirSync(journal).map(name => {
        const row = JSON.parse(fs.readFileSync(path.join(journal,name),'utf8'));
        assert.strictEqual(name,row.id+'.json');
        assert(row.boot && row.originBoot && Number.isFinite(Date.parse(row.at)));
        return row.uid;
    });
    assert.deepStrictEqual(records.sort(),[12204,12205,12206,12207]);
}
console.log('PASS '+mode);
