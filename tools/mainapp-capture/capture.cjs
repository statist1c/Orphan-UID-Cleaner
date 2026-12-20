'use strict';

const fs = require('fs');
const path = require('path');
const {spawn} = require('child_process');
const filterMainAppDlt = require('./filter-mainapp-dlt.cjs');
const {watchRegistry} = require('./registry-capture.cjs');

const directory = __dirname;
const report = path.join(directory, 'status.json');
const capture = path.join(directory, 'mainapp.log');
const duration = Number(process.argv[2] || 180) * 1000;
if (!Number.isInteger(duration) || duration < 1000 || duration > 180000) throw new Error('Invalid capture duration');
const status = {
    boot: fs.readFileSync('/proc/sys/kernel/random/boot_id', 'utf8').trim(),
    started: new Date().toISOString(), state: 'starting', attempts: 0, bytes: 0, retainedBytes: 0, oa01Messages: 0
};
function record() {
    fs.writeFileSync(report + '.next', JSON.stringify(status) + '\n', {mode:0o600});
    fs.renameSync(report + '.next', report);
}

for (const pair of [[capture + '.1', capture + '.2'], [capture, capture + '.1']]) {
    try { fs.renameSync(pair[0], pair[1]); }
    catch (error) { if (error.code !== 'ENOENT') throw error; }
}

let child, retry, force, finished = false, stopping = false;
const rolling = watchRegistry(directory,status.boot);
const filtered = filterMainAppDlt(message => {
    status.oa01Messages++;
    if (message) rolling.add(message);
});
filtered.on('data', chunk => {
    fs.appendFileSync(capture, new Date().toISOString() + ' ' + chunk, {mode:0o600});
    status.retainedBytes += chunk.length;
});
const progress = setInterval(record, 5000);
const deadline = setTimeout(() => {
    status.windowCompleted = true;
    if (process.argv[2]) return stop();
    status.state = 'finished';
    status.ended = new Date().toISOString();
    record();
}, duration);
record();

function finish() {
    if (finished) return;
    finished = true;
    clearTimeout(force);
    clearInterval(progress);
    clearTimeout(deadline);
    rolling.close();
    status.state = 'finished';
    status.ended = new Date().toISOString();
    record();
}

function stop() {
    if (stopping) return;
    stopping = true;
    status.interrupted = !status.windowCompleted;
    clearTimeout(retry);
    if (!child) return filtered.end(finish);
    child.kill('SIGTERM');
    force = setTimeout(() => child.kill('SIGKILL'), 2000);
}

function listen() {
    status.attempts++;
    child = spawn('/usr/bin/dlt-receive', ['-a', '127.0.0.1'], {stdio:['ignore','pipe','pipe']});
    child.on('error', error => { status.lastError = error.code || error.message; });
    child.stderr.on('data', chunk => {
        if (/connection refused|failed to connect|could not connect|connect.*failed/i.test(chunk.toString('utf8')))
            status.connectionFailed = true;
    });
    child.stdout.on('data', chunk => {
        if (!status.bytes) {
            status.firstByteAt = new Date().toISOString();
            status.firstByteUptimeSec = Math.floor(parseFloat(fs.readFileSync('/proc/uptime','utf8')));
        }
        status.bytes += chunk.length;
        if (!status.ended) status.state = 'receiving';
        filtered.write(chunk);
    });
    child.on('close', (code, signal) => {
        child = null;
        status.lastExit = signal || code;
        if (stopping) return filtered.end(finish);
        filtered.write('\n');
        retry = setTimeout(listen, 1000);
    });
}

process.on('SIGTERM', stop);
process.on('SIGINT', stop);
listen();
