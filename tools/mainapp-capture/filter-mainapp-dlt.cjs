'use strict';

const { Transform } = require('stream');
const MAX_LINE = 8192;
const MAX_CAPTURE_BYTES = 65536;
const startupMessage = /AppRegistry::_initAppsFromStorage|App::init\s+\S+.*failed due to/;
const sensitive = /token|password|credential|secret|bearer|authorization|cookie/i;
const vehicleId = /\b[A-HJ-NPR-Z0-9]{17}\b/g;

function filterMainAppDlt(onMainAppMessage) {
    let line = '', overflow = false, saved = 0;
    function consume(chunk, output) {
        for (const character of chunk) {
            if (character === '\n') {
                const isMainApp = !overflow && /\bOA01\b/.test(line);
                if (isMainApp && onMainAppMessage) onMainAppMessage();
                if (isMainApp && startupMessage.test(line) && !sensitive.test(line)) {
                    const result = line.replace(vehicleId, '[vehicle-id]').trim().slice(0, 1000) + '\n';
                    const bytes = Buffer.byteLength(result);
                    if (saved + bytes <= MAX_CAPTURE_BYTES) {
                        output.push(result);
                        saved += bytes;
                    }
                }
                line = '';
                overflow = false;
            } else if (!overflow) {
                if (line.length >= MAX_LINE) {
                    line = '';
                    overflow = true;
                } else line += character;
            }
        }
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
