'use strict';

const assert = require('assert');
const { cleanupPlans } = require('./cleaner');
const active = { uid: 12203, name: 'x_call', native: true, registered: true };
const rows = Array.from({ length: 5 }, (_, i) => ({
    uid: 12204 + i, name: 'x_call', native: true, registered: false, held: true, mtime: i
}));
const registry = new Map([[active.name, active.uid]]);
const plan = (entries, minimum) => cleanupPlans({ registry, rows: [active].concat(entries) }, minimum);
assert.deepStrictEqual(plan(rows.slice(0, 4)), []);
const batch = plan(rows)[0];
assert.strictEqual(batch.keep.uid, 12208);
assert.deepStrictEqual(batch.review.map(row => row.uid), [12204, 12205, 12206, 12207]);
assert.strictEqual(plan(rows.slice(1), 2)[0].keep.uid, batch.keep.uid);
assert.deepStrictEqual(plan(rows.slice(1)), []);
for (const flag of [{ registered: true }, { held: false }, { native: false }, { mtime: NaN }]) {
    assert.deepStrictEqual(plan(rows.slice(0, 4).concat(Object.assign({}, rows[4], flag))), []);
}
assert.deepStrictEqual(cleanupPlans({ registry: new Map(), rows }), []);
console.log('Threshold, batch continuation, retention order and candidate exclusions passed');

const { retainNewest } = require('./boot-cleanup');
const backups = [
    { uid: 12209, mtime: 2, directory: 'older-created-later' },
    { uid: 12207, mtime: 9, directory: 'newest-home' },
    { uid: 12206, mtime: 9, directory: 'lower-uid-tie' }
];
assert.strictEqual(retainNewest(backups).directory, 'newest-home');
console.log('Backup retention selects the newest freed home');
