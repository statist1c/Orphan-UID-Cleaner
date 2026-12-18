'use strict';

const fs = require('fs');
const https = require('https');
const dns = require('dns');
const {execFile,execFileSync} = require('child_process');
const path = require('path');
const {URL} = require('url');
const state = '/var/opt/orphan-uid-cleaner/recovery';
const config = '/var/opt/orphan-uid-cleaner/reporting.json';
const defaultSettings = {enabled:true,endpoint:'https://greenxhome.org/uid-report-receiver.php'};
const edits = ['atomic-registry-write','pkg-folder-retry','fresh-install-cleanup'];

function read(file) {
    try { return JSON.parse(fs.readFileSync(file,'utf8')); }
    catch (error) { if (error.code === 'ENOENT') return null; throw error; }
}

function write(name, value) {
    const file = path.join(state,name), tmp = file+'.next';
    fs.writeFileSync(tmp,JSON.stringify(value),{mode:0o600});
    fs.renameSync(tmp,file);
}

function vehicleSuffix() {
    const ownVin = process.env.VIN;
    if (ownVin && /^[A-HJ-NPR-Z0-9]{17}$/.test(ownVin) && ownVin.length === 17)
        return ownVin.slice(-7);
    const group = '/sys/fs/cgroup/systemd/oap.slice/oap-foreground.slice/oapcontroller.service/cgroup.procs';
    let pids;
    try { pids = fs.readFileSync(group,'utf8').trim().split(/\s+/).slice(0,256); }
    catch (error) { return null; }
    let suffix = null;
    for (const pid of pids) {
        if (!/^\d+$/.test(pid)) continue;
        let environment;
        try { environment = fs.readFileSync('/proc/'+pid+'/environ','utf8'); }
        catch (error) { continue; }
        const vin = environment.split('\0').find(entry => entry.length === 21 && /^VIN=[A-HJ-NPR-Z0-9]{17}$/.test(entry));
        if (!vin) continue;
        const candidate = vin.slice(-7);
        if (suffix && suffix !== candidate) return null;
        suffix = candidate;
    }
    return suffix;
}

function changes(previous, current) {
    if (!previous) return null;
    const held = new Set(previous.held);
    return current.held.filter(uid => !held.has(uid)).map(uid => {
        const app = current.homes[uid] || null;
        return {uid, app, previousRegisteredUid:app && previous.registered[app] || null,
            currentRegisteredUid:app && current.registered[app] || null};
    });
}

function registryTransitions(previous, current, tracked, uptimeSec) {
    const next = Object.assign(Object.create(null),tracked);
    if (!previous) return next;
    for (const app of Object.keys(previous)) {
        const oldUid = previous[app];
        const newUid = current[app] || null;
        if (oldUid === newUid) continue;
        next[app] = {
            app, oldUid, newUid, observedAtUptimeSec:uptimeSec,
            missingAtUptimeSec:newUid === null ? uptimeSec : null
        };
    }
    for (const app of Object.keys(next)) {
        const row = next[app];
        if (row.newUid === null && current[app]) {
            next[app] = Object.assign({},row,{newUid:current[app],observedAtUptimeSec:uptimeSec});
        }
    }
    return next;
}

function captureStatus(boot) {
    try {
        const capture = read('/var/opt/sysmon-mainapp-capture/current/status.json');
        if (!capture || capture.boot !== boot) return null;
        const output = execFileSync('systemctl',['show','sysmon-mainapp-capture','oapcontroller',
            '-p','Id','-p','ExecMainStartTimestampMonotonic'],{encoding:'utf8',timeout:1500});
        const times = Object.create(null);
        for (const section of output.trim().split(/\n\s*\n/)) {
            const id = /^Id=(.+)$/m.exec(section);
            const time = /^ExecMainStartTimestampMonotonic=(\d+)$/m.exec(section);
            if (id && time) times[id[1]] = Number(time[1]);
        }
        const start = times['sysmon-mainapp-capture.service'];
        const controller = times['oapcontroller.service'];
        const beforeAppController = start && controller ? start < controller : null;
        return {state:capture.state, received:capture.bytes > 0, matchedStartupError:capture.retainedBytes > 0,
            beforeAppController, oa01Messages:Number.isSafeInteger(capture.oa01Messages) ? capture.oa01Messages : null};
    } catch (error) { return null; }
}

function installSnapshots(since, through) {
    if (!Number.isFinite(since) || !Number.isFinite(through)) return null;
    try {
        return fs.readdirSync('/var/opt/mgu-deploy/backups').filter(name => {
            const match = /^(\d{4})(\d{2})(\d{2})T(\d{2})(\d{2})(\d{2})(\d{3})Z-install$/.exec(name);
            if (!match) return false;
            const time = Date.parse(match[1]+'-'+match[2]+'-'+match[3]+'T'+match[4]+':'+match[5]+':'+match[6]+'.'+match[7]+'Z');
            return time > since && time <= through;
        }).length;
    } catch (error) { return null; }
}

function privacy() {
    try {
        const record = read('/var/opt/app-privacy/edit-record.json');
        const latest = record && Array.isArray(record.latest) && record.latest.slice(-1)[0];
        if (!latest) return null;
        return {version:/^\d+\.\d+\.\d+$/.test(latest.appPrivacy) ? latest.appPrivacy : null,
            edits:edits.map(id => {
                const row = (latest.edits || []).find(item => item.id === id);
                return {id,result:row && /^[a-z -]{1,40}$/i.test(row.result) ? row.result : 'unknown'};
            })};
    } catch (error) { return null; }
}

function reasonCode(reason) {
    if (/unexpected owner UID/i.test(reason)) return 'unexpected-owner';
    if (/changed/i.test(reason)) return 'identity-changed';
    if (/quota/i.test(reason)) return 'quota-check';
    if (/backup|archive|space/i.test(reason)) return 'backup-check';
    return 'other-check';
}

function refusalDetail(reason) {
    if (/quota row is missing/i.test(reason)) return 'quota-row-missing';
    if (/quota.*mismatch/i.test(reason)) return 'quota-mismatch';
    if (/unexpected owner UID/i.test(reason)) return 'unexpected-owner';
    return null;
}

function upload(endpoint, payload) {
    return new Promise((resolve,reject) => {
        const target = new URL(endpoint);
        if (target.protocol !== 'https:' || target.username || target.password || target.hash || target.search)
            return reject(new Error('Invalid reporting endpoint'));
        const lease = read('/run/mgu-uplink/lease.json');
        if (!lease || !Array.isArray(lease.dns) || !lease.dns.length)
            return reject(new Error('Internet Uplink DNS is unavailable'));
        dns.setServers(lease.dns);
        const request = https.request({lookup:(host, options, done) => {
            dns.resolve4(host,(error, addresses) => {
                if (error || !addresses.length) return done(error || new Error('No IPv4 address'));
                done(null,addresses[0],4);
            });
        },hostname:target.hostname,port:target.port || 443,path:target.pathname,
            method:'POST',headers:{'Content-Type':'application/json',
            'Content-Length':Buffer.byteLength(payload)}}, response => {
            response.resume();
            if (response.statusCode >= 200 && response.statusCode < 300) resolve();
            else reject(new Error('Reporting endpoint rejected request'));
        });
        request.setTimeout(8000,() => request.destroy(new Error('Reporting request timed out')));
        request.on('error',reject);
        request.end(payload);
    });
}

let sending = false;
async function collect(snapshot) {
    try { fs.mkdirSync(state,0o700); }
    catch (error) { if (error.code !== 'EEXIST') throw error; }
    const boot = fs.readFileSync('/proc/sys/kernel/random/boot_id','utf8').trim();
    const uptimeSec = Math.floor(parseFloat(fs.readFileSync('/proc/uptime','utf8')));
    const current = {boot, at:Date.now(), held:[],homes:Object.create(null),registered:Object.create(null),
        counts:{free:0,held:0,registered:0}};
    const appName = value => typeof value === 'string' && /^[a-zA-Z0-9_-]{1,80}$/.test(value);
    snapshot.registry.forEach((uid,id) => { if (appName(id)) current.registered[id]=uid; });
    snapshot.slots.forEach(slot => {
        current.counts[slot.state]++;
        if (slot.state !== 'held') return;
        current.held.push(slot.uid);
        if (appName(slot.name)) current.homes[slot.uid]=slot.name;
    });
    const baseline = read(path.join(state,'telemetry-baseline.json'));
    const last = baseline && baseline.current;
    const sameBoot = last && last.boot === boot;
    const previous = sameBoot ? baseline.previous : last;
    const anchor = sameBoot ? baseline.anchor || previous || last : previous;
    const tracked = Object.assign(Object.create(null),baseline && baseline.transitions);
    if (!sameBoot) {
        for (const app of Object.keys(tracked)) {
            const row = tracked[app];
            if (row.newUid !== null) delete tracked[app];
            else tracked[app] = Object.assign({},row,{
                originBoot:row.originBoot || last.boot, missingAtUptimeSec:null, observedAtUptimeSec:uptimeSec
            });
        }
    }
    const transitions = registryTransitions(last && last.registered,current.registered,tracked,uptimeSec);
    const newlyHeld = changes(anchor,current);
    const seenHolds = Array.from(new Set((sameBoot && baseline.seenHolds || [])
        .concat((newlyHeld || []).map(row => row.uid))));
    write('telemetry-baseline.json',{current,previous,anchor,transitions,seenHolds});
    const report = read(path.join(state,'uid-report.json'));
    const refusals = [];
    if (report && report.boot === boot) {
        (report.apps || []).forEach(group => (group.statuses || []).forEach(row => {
            if (row.reason && row.reasonFromCurrentRun && Number.isSafeInteger(row.uid))
                refusals.push({app:appName(group.app) ? group.app : null,uid:row.uid,reason:reasonCode(row.reason),detail:refusalDetail(row.reason)});
        }));
    }
    const heldNow = new Set(current.held);
    const registry = Object.keys(transitions).sort().map(app => {
        const row = transitions[app];
        return Object.assign({},row,{oldUidHeld:heldNow.has(row.oldUid)});
    }).slice(0,50);
    const cleanup = report && report.boot === boot && report.run && Number.isInteger(report.run.released)
        ? {released:report.run.released} : null;
    const sent = read(path.join(state,'telemetry-sent.json')) || {};
    const previousSent = sent.boot === boot ? sent : null;
    const capture = captureStatus(boot);
    const unresolved = Object.keys(transitions).some(app => transitions[app].newUid === null);
    const afterInitial = previousSent && Number.isInteger(previousSent.uptimeSec)
        ? uptimeSec - previousSent.uptimeSec : 600;
    const settling = previousSent && afterInitial < 600 &&
        (unresolved || afterInitial < 60 || (capture && capture.state !== 'finished'));
    const fingerprint = JSON.stringify([registry,newlyHeld,refusals,current.counts,seenHolds,cleanup,capture]);
    const payload = {schema:2,boot,previousBoot:previous ? previous.boot : null,
        phase:previousSent ? 'follow-up' : 'initial', observedAtUptimeSec:uptimeSec,
        baseline:anchor ? !anchor.counts ? 'legacy' : anchor.boot === boot ? 'same-boot' : 'complete' : 'missing',
        inventory:{before:anchor && anchor.counts || null,after:current.counts},
        activity:{bootChanged:previous ? previous.boot !== boot : null,
            installSnapshots:installSnapshots(anchor && anchor.at,current.at),cleanup},
        capture,registry,
        summary:previousSent ? 'settled' : 'early',
        slotChanges:{newlyHeld:anchor ? seenHolds.length : null,released:cleanup ? cleanup.released : null,
            netFree:anchor && anchor.counts ? current.counts.free-anchor.counts.free : null},
        appPrivacyLastRecorded:privacy(),newlyHeld:newlyHeld && newlyHeld.slice(0,50),
        newlyHeldCount:newlyHeld === null ? null : newlyHeld.length,refusals:refusals.slice(0,25)};
    let metadata;
    try { metadata = fs.lstatSync(config); }
    catch (error) { if (error.code !== 'ENOENT') throw error; }
    const trusted = metadata && metadata.isFile() && metadata.uid === 0 && !(metadata.mode & 0o022);
    const settings = !metadata ? defaultSettings : trusted ? read(config) : null;
    write('diagnostic-export.json',payload);
    if (!settings || settings.enabled !== true || typeof settings.endpoint !== 'string' || sending || settling ||
        (previousSent && (previousSent.phase !== 'initial' || (previousSent.fingerprint === fingerprint && !unresolved))) ||
        !(registry.length || refusals.length || newlyHeld && newlyHeld.length || previousSent && seenHolds.length)) return;
    const suffix = settings.vinSuffix || vehicleSuffix();
    if (typeof suffix === 'string' && suffix.length === 7 && /^[A-HJ-NPR-Z0-9]+$/.test(suffix))
        payload.vinSuffix = suffix;
    sending = true;
    try {
        const uid = Number(fs.readFileSync('/var/opt/orphan-uid-cleaner/internet-uids','utf8').trim());
        if (!Number.isInteger(uid) || uid < 59000 || uid > 59999)
            throw new Error('Diagnostic uploader UID is unavailable');
        await new Promise((resolve,reject) => {
            const worker = execFile(process.execPath,[__filename,'--upload',settings.endpoint],
                {uid,gid:uid,env:{},timeout:12000}, error => error ? reject(new Error('Diagnostic delivery failed')) : resolve());
            worker.stdin.on('error', () => {});
            worker.stdin.end(JSON.stringify(payload));
        });
        write('telemetry-sent.json',{boot,phase:payload.phase,fingerprint,uptimeSec});
    } finally { sending = false; }
}

if (require.main === module && process.argv[2] === '--upload') {
    upload(process.argv[3],fs.readFileSync(0,'utf8')).catch(() => { process.exitCode = 1; });
}

module.exports = {changes,collect,reasonCode,vehicleSuffix,registryTransitions};
