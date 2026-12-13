'use strict';

const fs = require('fs');
const https = require('https');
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

function changes(previous, current) {
    if (!previous) return null;
    const held = new Set(previous.held);
    return current.held.filter(uid => !held.has(uid)).map(uid => {
        const app = current.homes[uid] || null;
        return {uid, app, previousRegisteredUid:app && previous.registered[app] || null,
            currentRegisteredUid:app && current.registered[app] || null};
    });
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

function upload(endpoint, payload) {
    return new Promise((resolve,reject) => {
        const target = new URL(endpoint);
        if (target.protocol !== 'https:' || target.username || target.password || target.hash || target.search)
            return reject(new Error('Invalid reporting endpoint'));
        const request = https.request({hostname:target.hostname,port:target.port || 443,path:target.pathname,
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
    const current = {boot,held:[],homes:Object.create(null),registered:Object.create(null)};
    const appName = value => typeof value === 'string' && /^[a-zA-Z0-9_-]{1,80}$/.test(value);
    snapshot.registry.forEach((uid,id) => { if (appName(id)) current.registered[id]=uid; });
    snapshot.slots.filter(slot => slot.state === 'held').forEach(slot => {
        current.held.push(slot.uid);
        if (appName(slot.name)) current.homes[slot.uid]=slot.name;
    });
    const baseline = read(path.join(state,'telemetry-baseline.json'));
    const previous = baseline && (baseline.current.boot === boot ? baseline.previous : baseline.current);
    const newlyHeld = changes(previous,current);
    write('telemetry-baseline.json',{current,previous});
    const report = read(path.join(state,'uid-report.json'));
    const refusals = [];
    if (report && report.boot === boot) {
        (report.apps || []).forEach(group => (group.statuses || []).forEach(row => {
            if (row.reason && row.reasonFromCurrentRun && Number.isSafeInteger(row.uid))
                refusals.push({app:appName(group.app) ? group.app : null,uid:row.uid,reason:reasonCode(row.reason)});
        }));
    }
    const payload = {schema:1,boot,previousBoot:previous ? previous.boot : null,
        appPrivacyLastRecorded:privacy(),newlyHeld:newlyHeld && newlyHeld.slice(0,100),
        newlyHeldCount:newlyHeld === null ? null : newlyHeld.length,refusals:refusals.slice(0,50)};
    write('diagnostic-export.json',payload);
    let metadata;
    try { metadata = fs.lstatSync(config); }
    catch (error) { if (error.code !== 'ENOENT') throw error; }
    if (metadata && (!metadata.isFile() || metadata.uid !== 0 || (metadata.mode & 0o022))) return;
    const settings = metadata ? read(config) : defaultSettings;
    if (!settings || settings.enabled !== true || typeof settings.endpoint !== 'string' || sending ||
        (read(path.join(state,'telemetry-sent.json')) || {}).boot === boot ||
        !(refusals.length || newlyHeld && newlyHeld.length)) return;
    sending = true;
    try {
        await upload(settings.endpoint,JSON.stringify(payload));
        write('telemetry-sent.json',{boot});
    } finally { sending = false; }
}

module.exports = {changes,collect,reasonCode};
