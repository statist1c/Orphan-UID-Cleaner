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
const home = uid => root+'/oap_'+uid;
const create = p => fs.mkdirSync(p,{recursive:true});
create(manager+'/data/apps');create(manager+'/security');create(base);create(path.dirname(storage));
fs.writeFileSync(manager+'/security/uids.txt','');
fs.writeFileSync(manager+'/data/apps/x_call.json', '{"userId":12203}');
fs.writeFileSync(base+'/base.json','{"usableUidsAndGids":{"min":12203,"max":12450}}');
for (let uid=12203;uid<=newest;uid++) {
    create(home(uid)+'/source');
    fs.writeFileSync(home(uid)+'/source/package.json', '{"name":"x_call","version":"1"}');
    fs.chownSync(home(uid)+'/source/package.json',uid,uid);
    fs.symlinkSync('/usr/lib/certmgr.node', home(uid)+'/source/certmgr.node');
    fs.utimesSync(home(uid),uid,uid);
    state.set(uid,[4,100,100,1,0,0]);
}
if(mode==='outside') state.get(blocked)[3]++;
cp.execFileSync = (file,args,options) => {
    if(file==='df' && mode==='lowspace') return 'Filesystem 1024-blocks Used Available Capacity Mounted on\nfixture 100 99 1 99% /var/opt\n';
    if(file==='/bin/systemctl') return mode==='active'?'ActiveState=active\n':'ActiveState=inactive\n';
    if(file==='/usr/sbin/repquota') {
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
        if(inject && ['interrupt','reassigned','partial'].includes(mode)) throw Error('Injected quota failure after staging');
        events.push(uid);
        state.set(uid,[4,0,0,1,0,0]);
        return Buffer.alloc(0);
    }
    if(file==='tar') {
        if(mode==='archive' && args[0]==='-xOf') return Buffer.from('corrupt');
        return original('bsdtar',args,options);
    }
    return original(file,args,options);
};
const source='/tmp/package/files';
const {cleanupPlans}=require(source+'/cleaner');
const worker=require(source+'/boot-cleanup');
function inventory() {
    return { registry:new Map([['x_call',12203]]), rows:Array.from(state).filter(([uid])=>fs.existsSync(home(uid))).map(([uid])=>({
        uid,name:'x_call',native:true,registered:uid===12203,held:true,version:'1',mtime:fs.statSync(home(uid)).mtime.getTime()
    })) };
}
const plans=()=>cleanupPlans(inventory(),2);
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
if(['interrupt','reassigned','partial'].includes(mode)) {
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
        assert(fs.readFileSync(storage+'/cleanup.jsonl','utf8').includes('resumed-and-released'));
    }

} else {
    const result=worker.run(cleanupPlans(inventory()),plans).map(row=>row.uid);
    const expected=mode==='success'?[12204,12205,12206,12207]:mode==='outside'?[12205,12206,12207]:[];
    assert.deepStrictEqual(result,expected);
    assert.deepStrictEqual(events,expected);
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
assert.strictEqual(fs.readlinkSync(home(newest)+'/source/certmgr.node'),'/usr/lib/certmgr.node');
console.log('PASS '+mode);
