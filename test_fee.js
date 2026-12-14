// Pulls the fee block out of the patched server.js and checks it matches the Python rule.
const fs = require('fs'); const assert = require('assert');
const src = fs.readFileSync(__dirname + '/server.js', 'utf8');
const a = src.indexOf('const FEE_PERCENT'); const b = src.indexOf('const FUND_MIN');
const mk = (envv) => new Function('env', 'isTg', src.slice(a, b) + '; return { feeFor };')((k, d) => (k in envv ? envv[k] : d), (id) => /^999\d{1,12}$/.test(String(id)));
let f = mk({}).feeFor; assert.strictEqual(f(5000, '2348012345678'), 125);
f = mk({ WA_FEE_FLAT_NGN: 50 }).feeFor;
assert.strictEqual(f(5000, '2348012345678'), 175); assert.strictEqual(f(5000, '9991234567'), 125); assert.strictEqual(f(5000), 125);
f = mk({ WA_FEE_FLAT_NGN: 50, WA_FEE_WAIVE_ABOVE_NGN: 20000 }).feeFor;
assert.strictEqual(f(20000, '2348012345678'), 500); assert.strictEqual(f(19999, '2348012345678'), 549.98);
console.log('node fee tests OK');
