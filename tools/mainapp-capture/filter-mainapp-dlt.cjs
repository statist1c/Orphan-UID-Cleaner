'use strict';

const { Transform } = require('stream');
const MAX_LINE = 8192;
const MAX_CAPTURE_BYTES = 65536;
const startupMessage = /AppRegistry::_initAppsFromStorage|App::init\s+\S+.*failed due to/;
const sensitive = /token|password|credential|secret|bearer|authorization|cookie/i;
const vehicleId = /\b[A-HJ-NPR-Z0-9]{17}\b/g;

function filterMainAppDlt(onMainAppMessage) {
    let carry = '', overflow = false, saved = 0;
    function consume(chunk, output) {
        const lines = chunk.split('\n');
        const tail = lines.pop();
        for (const part of lines) {
            if (!overflow && carry.length + part.length <= MAX_LINE) {
                const line = carry + part;
                if (/\bOA01\b/.test(line)) {
                    const safe = sensitive.test(line) ? null : line.replace(vehicleId,'[vehicle-id]').trim().slice(0,1000);
                    if (onMainAppMessage) onMainAppMessage(safe);
                    if (safe && startupMessage.test(line)) {
                        const bytes = Buffer.byteLength(safe) + 1;
                        if (saved + bytes <= MAX_CAPTURE_BYTES) {
                            output.push(safe+'\n');
                            saved += bytes;
                        }
                    }
                }
            }
            carry = '';
            overflow = false;
        }
        if (!overflow && carry.length + tail.length <= MAX_LINE) carry += tail;
        else { carry = ''; overflow = true; }
    }
    const decoder = new (require('string_decoder').StringDecoder)('utf8');
    return new Transform({
        transform(chunk, encoding, done) {
            consume(decoder.write(chunk), this);
            done();
        },
        flush(done) {
            consume(decoder.end() + '\n', this);
            done();
        },
    });
}

module.exports = filterMainAppDlt;
if (require.main === module) process.stdin.pipe(filterMainAppDlt()).pipe(process.stdout);
