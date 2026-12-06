// Run with: node tests/engine.test.js
global.window = globalThis;
require('../js/data.js');
require('../js/engine.js');
const assert = require('assert');
const cases = [
  ['Dear Customer, your SBI account will be BLOCKED today. Update KYC at http://sbi-kyc-update.xyz', 'high'],
  ['You are under digital arrest. Do not tell your family. Transfer money to RBI safe account for verification', 'high'],
  ['Earn Rs 5000 per day liking YouTube videos. Registration fee 499. Join t.me/jobs', 'high'],
  ['Enter your UPI PIN to receive the cashback of Rs 2,000', 'high'],
  ['Your electricity will be disconnected tonight. Call electricity officer 9123456780', 'high'],
  ['Link: http://amaz0n-deals.com', 'high'],
  ['Your OTP for login is 482913. Do not share it with anyone.', 'low'],
  ['Hey, are we meeting for lunch tomorrow at 1 pm?', 'low'],
  ['Rs 2,500.00 debited from A/c XX1234 to VPA swiggy@icici. Not you? Call 1800-1234', 'low'],
  ['Link: https://www.sbi.co.in', 'low']
];
let pass = 0;
for (const [text, want] of cases) {
  const r = ScamEngine.analyze(text);
  try { assert.strictEqual(r.level, want); pass++; console.log('✓', r.score.toString().padStart(3), want.padEnd(4), text.slice(0, 60)); }
  catch { console.log('✗', r.score, 'got', r.level, 'want', want, '|', text); }
}
console.log(`\n${pass}/${cases.length} passed`);
process.exit(pass === cases.length ? 0 : 1);
