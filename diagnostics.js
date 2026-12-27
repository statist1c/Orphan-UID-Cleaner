'use strict';

const fs = require('fs');
const https = require('https');
const dns = require('dns');
const {execFile,execFileSync} = require('child_process');
const path = require('path');
const crypto = require('crypto');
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

function registryTransitions(previous, current, tracked, uptimeSec, boot) {
    const next = Object.assign(Object.create(null),tracked);
    if (!previous) return next;
    for (const app of Object.keys(previous)) {
        const oldUid = previous[app];
        const newUid = current[app] || null;
        if (oldUid === newUid) continue;
        next[app] = {
            app, oldUid, newUid, observedAtUptimeSec:uptimeSec, originBoot:boot,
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

// Optional private sampler. Only aggregate values may cross the reporting boundary.
function pressureSummary(data,boot) {
    const layout = 'ms,fds,threads,rssKiB,availableKiB,registry,lost,suffix';
    const count = (n,max) => Number.isSafeInteger(n) && n >= 0 && n <= max;
    if (!data || data.v !== 1 || data.boot !== boot ||
        !['sampling','complete','interrupted'].includes(data.state) ||
        !Array.isArray(data.columns) || data.columns.length !== 8 ||
        !data.columns.every(s => typeof s === 'string') || data.columns.join(',') !== layout ||
        !Array.isArray(data.rows) || !data.rows.length || data.rows.length > 120 ||
        !(data.limit === null || count(data.limit,2147483647))) return null;
    let last = -1, peakFds = 0, peakThreads = null, peakRssKiB = null, minAvailableKiB = null;
    let lossSamples = 0, suffixLossSamples = 0;
    let losses = 0, firstLossMs = null, lastLossMs = null, fdsBeforeLoss = null, fdsAtLoss = null, peakFdsBeforeLoss = null, previous;
    for (const row of data.rows) {
        if (!Array.isArray(row) || row.length !== 8) return null;
        const [ms,fds,threads,rss,available,registered,lost] = row;
        if (!count(ms,2147483647) || ms < last || !count(fds,2147483647) ||
            ![threads,rss,available].every(n => n === null || count(n,2147483647)) ||
            !count(registered,65535) || !count(lost,65535) ||
            (lost ? typeof row[7] !== 'boolean' : row[7] !== null) ||
            (previous ? lost > previous[5] : lost !== 0)) return null;
        if (lost) {
            lossSamples++;
            if (row[7]) suffixLossSamples++;
            if (!losses) {
                firstLossMs = ms;
                fdsBeforeLoss = previous[1];
                peakFdsBeforeLoss = peakFds;
                fdsAtLoss = fds;
            }
            lastLossMs = ms;
            losses += lost;
        }
        peakFds = Math.max(peakFds,fds);
        if (threads !== null) peakThreads = Math.max(peakThreads || 0,threads);
        if (rss !== null) peakRssKiB = Math.max(peakRssKiB || 0,rss);
        if (available !== null && (minAvailableKiB === null || available < minAvailableKiB)) minAvailableKiB = available;
        last = ms;
        previous = row;
    }
    if (losses !== data.lost || peakFds !== data.peak) return null;
    return {boot,state:data.state,samples:data.rows.length,startMs:data.rows[0][0],endMs:last,
        fdLimit:data.limit,peakFds,peakThreads,peakRssKiB,minAvailableKiB,
        losses,lossSamples,suffixLossSamples,firstLossMs,lastLossMs,fdsBeforeLoss,fdsAtLoss,peakFdsBeforeLoss};
}

function startupPressure(boot) {
    if (typeof boot !== 'string' || !/^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/.test(boot)) return null;
    const dir = '/var/opt/mgu-registry-path-trace-20261208';
    try {
        const st = fs.lstatSync(dir);
        if (!st.isDirectory() || st.uid !== 0 || (st.mode & 0o077)) return null;
    } catch (ignored) { return null; }
    for (const name of ['pressure-boot-'+boot+'.json','pressure-last-drop.json']) {
        try {
            const file = path.join(dir,name);
            const st = fs.lstatSync(file);
            if (!st.isFile() || st.uid !== 0 || (st.mode & 0o077) || st.size > 32768) continue;
            const summary = pressureSummary(read(file),boot);
            if (summary) return summary;
        } catch (ignored) { /* Missing or incomplete samples must never interrupt reporting. */ }
    }
    return null;
}

function captureStatus(boot) {
    try {
        const capture = read('/var/opt/sysmon-mainapp-capture/current/status.json');
        if (!capture || capture.boot !== boot) return {state:'starting',received:false,
            matchedStartupError:false,beforeAppController:null,oa01Messages:null,outcome:'not-observed'};
        let output = '';
        try { output = execFileSync('systemctl',['show','sysmon-mainapp-capture','oapcontroller',
            '-p','Id','-p','ExecMainStartTimestampMonotonic'],{encoding:'utf8',timeout:1500});
        } catch (error) { /* Capture evidence remains available without service ordering. */ }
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
            beforeAppController, oa01Messages:Number.isSafeInteger(capture.oa01Messages) ? capture.oa01Messages : null,
            outcome:captureOutcome(capture), attempts:capture.attempts,
            failure:capture.lastError ? 'receiver-start' : capture.connectionFailed ? 'connection' :
                capture.lastExit ? 'receiver-exit' : null,
            receiverExitCode:Number.isSafeInteger(capture.lastExit) ? capture.lastExit : null,
            firstByteUptimeSec:capture.firstByteUptimeSec,
            windowCompleted:typeof capture.windowCompleted === 'boolean' ? capture.windowCompleted : null};
    } catch (error) { return null; }
}

function tailRows(file, limit) {
    let fd;
    try {
        fd = fs.openSync(file,'r');
        const size = fs.fstatSync(fd).size;
        const offset = Math.max(0,size-limit);
        const buffer = Buffer.alloc(size-offset);
        const bytes = fs.readSync(fd,buffer,0,buffer.length,offset);
        const lines = buffer.toString('utf8',0,bytes).split('\n');
        if (offset) lines.shift();
        return lines.map(line => {
            try { return JSON.parse(line); } catch (error) { return null; }
        }).filter(Boolean);
    } catch (error) { return []; }
    finally { if (fd !== undefined) fs.closeSync(fd); }
}

function bootEvidence(rows,boot,since,until,app) {
    const kinds = new Set(['install','update','uninstall','remove','rollback']);
    const phases = new Set(['prepared','homes_moving','launch_confirmed','committed','failed','rollback']);
    return rows.filter(row => row.bootId === boot && Date.parse(row.utc) >= since && Date.parse(row.utc) <= until)
        .map(row => {
            const inflight = row.inflight;
            if (row.event === 'deploy-context' && inflight && inflight.id === app &&
                kinds.has(inflight.action) && phases.has(inflight.phase))
                return {kind:inflight.action,phase:inflight.phase,at:row.utc};
            if (row.event === 'deploy-context' && inflight && inflight.id === app)
                return {kind:'deploy-transaction',phase:'in-flight',at:row.utc};
            if (row.event === 'registry-change' && row.app === app)
                return {kind:'registry-observation',phase:row.after && row.after.uid ? 'present' : 'absent',at:row.utc};
            if (row.event === 'mainapp-startup-error' && row.app === app)
                return {kind:'mainapp-startup-error',phase:'failed',at:row.utc};
            return null;
        }).filter(Boolean).slice(-8);
}

function mainAppEvidence(boot, status) {
    if (!status || status.boot !== boot) return [];
    try {
        return fs.readFileSync('/var/opt/sysmon-mainapp-capture/current/mainapp.log','utf8').split('\n')
            .map(line => {
                const utc = line.slice(0,24);
                if (!/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$/.test(utc) ||
                    Date.parse(utc) < Date.parse(status.started)) return null;
                const match = /App::init\s+([a-zA-Z0-9_-]{1,80})\b.*failed due to/.exec(line) ||
                    /AppRegistry::_initAppsFromStorage.*appId\s+([a-zA-Z0-9_-]{1,80})\b.*Ignoring App/.exec(line);
                return match ? {bootId:boot,utc,event:'mainapp-startup-error',app:match[1]} : null;
            }).filter(Boolean).slice(-20);
    } catch (error) { return []; }
}

function updateIncidents(saved, previous, current, coverage, timeline, originCapture) {
    const incidents = saved.slice();
    if (!previous) return incidents;
    const names = new Set(Object.keys(previous.registered).concat(incidents.filter(row => row.newUid === null).map(row => row.app)));
    for (const app of names) {
        const prior = previous.registered[app], next = current.registered[app] || null;
        const open = incidents.find(row => row.app === app && row.newUid === null);
        if (open && next !== null) {
            open.newUid = next;
            open.resolvedBoot = current.boot;
            open.resolvedUptimeSec = current.uptimeSec;
            open.resolvedOldSlot = coverage[open.oldUid] || null;
            open.resolutionContext = timeline(open.app);
            open.revision = 2;
        } else if (!open && prior && prior !== next && coverage[prior]) {
            const id = crypto.createHash('sha256').update(JSON.stringify([current.boot,current.uptimeSec,app,prior])).digest('hex').slice(0,24);
            incidents.push({id,revision:1,app,oldUid:prior,newUid:next,originBoot:current.boot,
                firstObservedUptimeSec:current.uptimeSec,oldSlot:coverage[prior],context:timeline(app),originCapture,
                resolvedBoot:next === null ? null : current.boot,
                resolvedUptimeSec:next === null ? null : current.uptimeSec,
                resolvedOldSlot:next === null ? null : coverage[prior]});
        }
    }
    return incidents.slice(-128);
}

function slotEvidence(slot, registeredApps) {
    const home = typeof slot.homePresent === 'boolean' ? slot.homePresent : null;
    const quota = typeof slot.quotaPresent === 'boolean' ? slot.quotaPresent : null;
    const evidence = {state:slot.state,home,quota,registeredApps};
    if (slot.state === 'held' && home === false && quota === true) evidence.classification = 'quota-only';
    return evidence;
}

function refusalEvidence(row) {
    if (!row || !Number.isInteger(row.ownerUid) || !Number.isInteger(row.ownerGid) ||
        row.ownerUid < 0 || row.ownerGid < 0 || row.ownerUid > 2147483647 || row.ownerGid > 2147483647 ||
        !['file','directory','symlink','other'].includes(row.type)) return null;
    return {ownerUid:row.ownerUid,ownerGid:row.ownerGid,fileType:row.type,
        ownerRegistered:Array.isArray(row.registryApps) && row.registryApps.length > 0};
}

function captureOutcome(capture) {
    if (capture.retainedBytes > 0) return 'startup-error-matched';
    if (capture.interrupted) return 'interrupted';
    if (capture.state !== 'finished') return 'in-progress';
    if (!capture.bytes && capture.connectionFailed) return 'connection-failed';
    if (!capture.bytes) return capture.lastError || capture.lastExit ? 'receiver-failed' : 'no-dlt-bytes';
    return capture.oa01Messages ? 'oa01-no-startup-match' : 'dlt-without-oa01';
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

function firmwareBuild() {
    try {
        const label = fs.readFileSync('/etc/os-release-id-dlt','utf8').split('\n')[0].trim();
        const match = /^BMW MGU (P[0-9][a-zA-Z0-9._-]{1,79})(?:\s|$)/.exec(label);
        if (match) return match[1];
    } catch (error) { /* Fall back to the standard build identifier. */ }
    try {
        const release = fs.readFileSync('/etc/os-release','utf8');
        const match = /^BUILD_ID="?([a-zA-Z0-9._-]{1,80})"?$/m.exec(release);
        return match ? match[1] : null;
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
            else {
                const error = new Error('Reporting endpoint rejected request');
                error.statusCode = response.statusCode;
                reject(error);
            }
        });
        request.setTimeout(8000,() => request.destroy(new Error('Reporting request timed out')));
        request.on('error',reject);
        request.end(payload);
    });
}

const outbox = path.join(state,'telemetry-outbox');
const receipts = path.join(state,'release-events');

function entries(directory) {
    try { return fs.readdirSync(directory).filter(name => /^[a-zA-Z0-9-]+\.json$/.test(name)).sort(); }
    catch (error) { if (error.code === 'ENOENT') return []; throw error; }
}

function persist(file,value) {
    const next = file+'.next';
    fs.writeFileSync(next,JSON.stringify(value),{mode:0o600});
    const fd = fs.openSync(next,'r');
    try { fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
    fs.renameSync(next,file);
    const dir = fs.openSync(path.dirname(file),'r');
    try { fs.fsyncSync(dir); } finally { fs.closeSync(dir); }
}

let sending = false;
async function drain(endpoint) {
    if (sending) return;
    const queued = entries(outbox).map(name => {
        const file = path.join(outbox,name);
        return {file,job:read(file)};
    }).filter(row => row.job && row.job.endpoint === endpoint);
    queued.sort((a,b) => a.job.queuedAt - b.job.queuedAt);
    if (!queued.length) return;
    const first = queued[0];
    const {file,job} = first.job.phase === 'follow-up'
        ? queued.find(row => row.job.boot === first.job.boot && row.job.phase === 'initial') || first : first;
    sending = true;
    try {
        const uid = Number(fs.readFileSync('/var/opt/orphan-uid-cleaner/internet-uids','utf8').trim());
        if (!Number.isInteger(uid) || uid < 59000 || uid > 59999)
            throw new Error('Diagnostic uploader UID is unavailable');
        await new Promise((resolve,reject) => {
            const worker = execFile(process.execPath,[__filename,'--upload',endpoint],
                {uid,gid:uid,env:{},timeout:12000}, error => error ? reject(error) : resolve());
            worker.stdin.on('error', () => {});
            let body = JSON.stringify(job.payload);
            if (job.payload.startupPressure && Buffer.byteLength(body) > 32768) {
                const compact = Object.assign({},job.payload);
                delete compact.startupPressure;
                body = JSON.stringify(compact);
            }
            worker.stdin.end(body);
        });
        const markerFile = path.join(state,'telemetry-sent.json');
        const marker = read(markerFile) || {boot:job.boot,phase:job.phase,fingerprint:job.fingerprint,uptimeSec:job.uptimeSec};
        marker.eventIds = Array.from(new Set((marker.eventIds || []).concat(job.eventIds || [])));
        persist(markerFile,marker);
        fs.unlinkSync(file);
    } catch (error) {
        if (error.code !== 65) throw new Error('Diagnostic delivery failed');
        const rejected = path.join(state,'telemetry-rejected');
        try { fs.mkdirSync(rejected,0o700); }
        catch (failure) { if (failure.code !== 'EEXIST') throw failure; }
        persist(path.join(rejected,path.basename(file)),job);
        fs.unlinkSync(file);
    } finally { sending = false; }
}

function slotEvents(last,current,releaseEvents) {
    if (!last || !last.states) return [];
    const releases = new Set(releaseEvents.filter(event => event.boot === current.boot &&
        Date.parse(event.at) > last.at && Date.parse(event.at) <= current.at).map(event => event.uid));
    const owners = snapshot => new Map(Object.keys(snapshot.registered || {}).map(app => [snapshot.registered[app],app]));
    const oldOwners = owners(last), newOwners = owners(current);
    const result = [];
    for (const uid of Object.keys(current.states)) {
        const from = last.states[uid], to = current.states[uid];
        if (!from) continue;
        if (from === to && (to !== 'registered' || oldOwners.get(Number(uid)) === newOwners.get(Number(uid)))) continue;
        const kind = from === to ? 'registered-reuse' : to === 'registered' ? 'registered' : to === 'held' ? 'held' :
            releases.has(Number(uid)) ? 'cleaner-release-observed' : 'free-origin-unknown';
        result.push({uid:Number(uid),from,to,kind});
    }
    return result;
}

async function collect(snapshot) {
    try { fs.mkdirSync(state,0o700); }
    catch (error) { if (error.code !== 'EEXIST') throw error; }
    const boot = fs.readFileSync('/proc/sys/kernel/random/boot_id','utf8').trim();
    const uptimeSec = Math.floor(parseFloat(fs.readFileSync('/proc/uptime','utf8')));
    const current = {boot, uptimeSec, at:Date.now(), held:[],homes:Object.create(null),registered:Object.create(null),
        counts:{free:0,held:0,registered:0},states:Object.create(null)};
    const appName = value => typeof value === 'string' && /^[a-zA-Z0-9_-]{1,80}$/.test(value);
    snapshot.registry.forEach((uid,id) => { if (appName(id)) current.registered[id]=uid; });
    const coverage = Object.create(null), registeredByUid = new Map();
    Object.keys(current.registered).sort().forEach(app => {
        const uid = current.registered[app];
        const apps = registeredByUid.get(uid) || [];
        if (apps.length < 8) apps.push(app);
        registeredByUid.set(uid,apps);
    });
    snapshot.slots.forEach(slot => {
        if (!Object.prototype.hasOwnProperty.call(current.counts,slot.state) || current.states[slot.uid])
            throw new Error('Invalid or duplicate inventory slot');
        current.counts[slot.state]++;
        current.states[slot.uid] = slot.state;
        coverage[slot.uid] = slotEvidence(slot,registeredByUid.get(slot.uid) || []);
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
    const transitions = registryTransitions(last && last.registered,current.registered,tracked,uptimeSec,boot);
    const ledger = entries(receipts).map(name => read(path.join(receipts,name))).filter(Boolean);
    const observed = slotEvents(last,current,ledger);
    const newlyHeld = changes(anchor,current);
    const seenHolds = Array.from(new Set((sameBoot && baseline.seenHolds || [])
        .concat((newlyHeld || []).map(row => row.uid))));
    const activityEvents = (sameBoot && baseline.activityEvents || []).concat(observed).slice(-100);
    const trace = tailRows('/var/opt/mgu-uid-trace/events.jsonl',128*1024);
    let localCapture;
    try { localCapture = read('/var/opt/sysmon-mainapp-capture/current/status.json'); }
    catch (error) { /* A missing capture sample leaves its evidence unavailable. */ }
    trace.push(...mainAppEvidence(boot,localCapture));
    let deploy;
    try { deploy = read('/var/opt/mgu-deploy/state.json'); }
    catch (error) { /* A concurrent deploy write can leave this sample without context. */ }
    if (deploy && deploy.inflight && deploy.inflight.boot === boot)
        trace.push({event:'deploy-context',bootId:boot,utc:new Date(current.at).toISOString(),inflight:deploy.inflight});
    const timeline = app => bootEvidence(trace,boot,current.at-180000,current.at,app);
    const savedIncidents = baseline && baseline.incidents || [];
    const originCapture = localCapture && localCapture.boot === boot ? {
        firstByteUptimeSec:localCapture.firstByteUptimeSec,
        received:localCapture.bytes > 0,
        outcome:captureOutcome(localCapture)
    } : null;
    const incidents = updateIncidents(savedIncidents,last,current,coverage,timeline,originCapture);
    const queuedIncidentKeys = baseline && baseline.queuedIncidentKeys || [];
    persist(path.join(state,'telemetry-baseline.json'),{current,previous,anchor,transitions,seenHolds,activityEvents,
        incidents,queuedIncidentKeys});
    const report = read(path.join(state,'uid-report.json'));
    const refusals = [];
    if (report && report.boot === boot) {
        (report.apps || []).forEach(group => (group.statuses || []).forEach(row => {
            if (row.reason && row.reasonFromCurrentRun && Number.isSafeInteger(row.uid))
                refusals.push({app:appName(group.app) ? group.app : null,uid:row.uid,reason:reasonCode(row.reason),detail:refusalDetail(row.reason)});
        }));
    }
    const cleanupLog = tailRows(path.join(state,'cleanup.jsonl'),128*1024);
    cleanupLog.filter(row => row.boot === boot && row.event === 'ownership-diagnostic').forEach(row => {
        const evidence = refusalEvidence(row);
        if (!evidence || !Number.isSafeInteger(row.uid)) return;
        let refusal = refusals.find(item => item.uid === row.uid && item.reason === 'unexpected-owner');
        if (!refusal) {
            refusal = {uid:row.uid,app:current.homes[row.uid] || null,reason:'unexpected-owner',detail:'unexpected-owner'};
            refusals.push(refusal);
        }
        refusal.evidence = evidence;
    });
    const heldNow = new Set(current.held);
    const registry = Object.keys(transitions).sort().map(app => {
        const row = transitions[app];
        return Object.assign({},row,{oldUidHeld:heldNow.has(row.oldUid),oldUidState:current.states[row.oldUid] || 'unknown'});
    }).slice(0,50);
    const cleanup = report && report.boot === boot && report.run && Number.isInteger(report.run.released)
        ? {released:report.run.released} : null;
    const savedMarker = read(path.join(state,'telemetry-sent.json')) || {};
    const pending = entries(outbox).map(name => read(path.join(outbox,name))).filter(Boolean);
    const sent = pending.find(row => row.boot === boot && row.phase === 'follow-up') ||
        pending.find(row => row.boot === boot && row.phase === 'initial') || savedMarker;
    const previousSent = sent.boot === boot ? sent : null;
    const capture = captureStatus(boot);
    const bootEvents = ledger.filter(event => event.boot === boot);
    const reported = new Set(savedMarker.eventIds || []);
    pending.forEach(row => (row.eventIds || []).forEach(id => reported.add(id)));
    const reportEvents = ledger.filter(event => !reported.has(event.id))
        .sort((a,b) => a.at.localeCompare(b.at)).slice(0,32);
    const unresolved = Object.keys(transitions).some(app => transitions[app].newUid === null);
    const afterInitial = previousSent && Number.isInteger(previousSent.uptimeSec)
        ? uptimeSec - previousSent.uptimeSec : 600;
    const settling = previousSent && afterInitial < 600 &&
        (unresolved || afterInitial < 60 || (capture && capture.state !== 'finished'));
    const pressure = startupPressure(boot);
    const fingerprint = JSON.stringify([registry,newlyHeld,refusals,current.counts,seenHolds,cleanup,capture,activityEvents,bootEvents.length]
        .concat(pressure ? [pressure] : []));
    const payload = {schema:2,boot,previousBoot:previous ? previous.boot : null,
        phase:previousSent ? 'follow-up' : 'initial', observedAtUptimeSec:uptimeSec,
        baseline:anchor ? !anchor.counts ? 'legacy' : anchor.boot === boot ? 'same-boot' : 'complete' : 'missing',
        inventory:{before:anchor && anchor.counts || null,after:current.counts},
        activity:{bootChanged:previous ? previous.boot !== boot : null,
            installSnapshots:installSnapshots(anchor && anchor.at,current.at),cleanup},
        capture,registry,
        reportId:boot+(previousSent ? '-follow-up' : '-initial'),
        totalPool:snapshot.slots.length,
        cleanerVersion:require('./component.json').version,
        firmwareBuild:firmwareBuild(),
        slotEvents:activityEvents.slice(-50),
        releaseAccounting:{
            perReport:reportEvents.length,
            bootTotal:bootEvents.length,
            cumulative:ledger.length,
            events:reportEvents
        },
        summary:previousSent ? 'settled' : 'early',
        slotChanges:{newlyHeld:anchor ? seenHolds.length : null,released:cleanup ? cleanup.released : null,
            netFree:anchor && anchor.counts ? current.counts.free-anchor.counts.free : null},
        appPrivacyLastRecorded:privacy(),newlyHeld:newlyHeld && newlyHeld.slice(0,50),
        newlyHeldCount:newlyHeld === null ? null : newlyHeld.length,refusals:refusals.slice(0,25)};
    if (pressure) payload.startupPressure = pressure;
    let metadata;
    try { metadata = fs.lstatSync(config); }
    catch (error) { if (error.code !== 'ENOENT') throw error; }
    const trusted = metadata && metadata.isFile() && metadata.uid === 0 && !(metadata.mode & 0o022);
    const settings = !metadata ? defaultSettings : trusted ? read(config) : null;
    write('diagnostic-export.json',payload);
    if (!settings || settings.enabled !== true || typeof settings.endpoint !== 'string') return;
    const existingIncidents = new Set((baseline && baseline.queuedIncidentKeys || [])
        .concat(pending.map(row => row.incidentKey).filter(Boolean)));
    const incident = incidents.find(row => !existingIncidents.has(row.id+'-'+row.revision));
    const eligible = !settling &&
        (!previousSent || previousSent.phase === 'initial' && (previousSent.fingerprint !== fingerprint || unresolved || reportEvents.length)) &&
        (registry.length || refusals.length || (newlyHeld && newlyHeld.length) || activityEvents.length ||
            reportEvents.length);
    if (eligible || incident) {
        try { fs.mkdirSync(outbox,0o700); }
        catch (error) { if (error.code !== 'EEXIST') throw error; }
        if (entries(outbox).length >= 256) {
            await drain(settings.endpoint);
            return;
        }
        const suffix = settings.vinSuffix || vehicleSuffix();
        if (typeof suffix === 'string' && suffix.length === 7 && /^[A-HJ-NPR-Z0-9]+$/.test(suffix))
            payload.vinSuffix = suffix;
        if (!eligible) {
            const incidentKey = incident.id+'-'+incident.revision;
            payload.phase = 'incident';
            payload.summary = null;
            payload.reportId = boot+'-incident-'+incidentKey;
            payload.incident = Object.assign({},incident,{currentOldSlot:coverage[incident.oldUid] || null});
            if (incident.originBoot !== boot) {
                delete payload.startupPressure;
                const origin = startupPressure(incident.originBoot);
                if (origin) payload.startupPressure = origin;
            }
            payload.registry = [];
            payload.slotEvents = [];
            payload.newlyHeld = null;
            payload.newlyHeldCount = null;
            payload.releaseAccounting = {perReport:0,bootTotal:bootEvents.length,cumulative:ledger.length,events:[]};
            persist(path.join(outbox,payload.reportId+'.json'),{endpoint:settings.endpoint,payload,boot,
                phase:payload.phase,incidentKey,queuedAt:Date.now()});
            existingIncidents.add(incidentKey);
            persist(path.join(state,'telemetry-baseline.json'),{current,previous,anchor,transitions,seenHolds,
                activityEvents,incidents,queuedIncidentKeys:Array.from(existingIncidents).slice(-256)});
            await drain(settings.endpoint);
            return;
        }
        const file = path.join(outbox,payload.reportId+'.json');
        const eventIds = reportEvents.map(event => event.id);
        const marker = {boot,phase:payload.phase,fingerprint,uptimeSec};
        persist(file,Object.assign({endpoint:settings.endpoint,payload,queuedAt:Date.now(),eventIds},marker));
        marker.eventIds = Array.from(reported).concat(eventIds);
        persist(path.join(state,'telemetry-sent.json'),marker);
    }
    await drain(settings.endpoint);
}

if (require.main === module && process.argv[2] === '--upload') {
    upload(process.argv[3],fs.readFileSync(0,'utf8')).catch(error => {
        process.exitCode = [400,409,413,415].includes(error.statusCode) ? 65 : 1;
    });
}

module.exports = {changes,collect,reasonCode,vehicleSuffix,registryTransitions,slotEvents,captureOutcome,
    updateIncidents,refusalEvidence,bootEvidence,slotEvidence,pressureSummary,startupPressure};
