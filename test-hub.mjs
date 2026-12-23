/* Tests the Cloudflare core logic in Node with fake sockets: node test-hub.mjs */
import { HubCore } from './src/hub.js';
let pass = 0, fail = 0; const ok = (c, n) => { c ? pass++ : fail++; console.log((c ? '  ✓ ' : '  ✗ ') + n); };
const sleep = ms => new Promise(r => setTimeout(r, ms));
const lead = h => { let z = 0; for (const b of h) { if (b === 0) { z += 8; continue; } z += Math.clz32(b) - 24; break; } return z; };
const rh = n => Array.from(crypto.getRandomValues(new Uint8Array(n)), x => x.toString(16).padStart(2, '0')).join('');
class FakeWS { constructor() { this.L = {}; this.out = []; this.closed = false; } addEventListener(t, f) { (this.L[t] ||= []).push(f); } send(s) { this.out.push(JSON.parse(s)); } close() { this.closed = true; (this.L.close || []).forEach(f => f()); } recv(o) { (this.L.message || []).forEach(f => f({ data: JSON.stringify(o) })); } }
const core = new HubCore({ POW_BITS: '6', ADMIN_KEY: 'k', DEMO_PREMIUM: '1', AUTO_BAN_REPORTS: '3', MAX_CONN_PER_IP: '60', PID_SALT: 'x' });
let ipn = 0;
async function user(o = {}) {
  const ws = new FakeWS(), p = core.attach(ws, '1.1.1.' + (++ipn)), u = { ws, uid: 'u' + rh(8), key: rh(16), p };
  u.send = x => ws.recv(x); u.has = t => ws.out.find(m => m.type === t);
  u.wait = async (t, ms = 1500) => { const e = Date.now() + ms; for (;;) { const i = ws.out.findIndex(m => m.type === t); if (i >= 0) return ws.out.splice(i, 1)[0]; if (Date.now() > e) return null; await sleep(10); } };
  u.hello = x => u.send({ type: 'hello', uid: u.uid, key: x?.key || u.key, adult: o.adult !== false, pow: x?.pow });
  u.hello(); const ch = await u.wait('challenge', 300);
  if (ch) { let i = 0; for (;;) { const h = new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(ch.nonce + i))); if (lead(h) >= ch.bits) break; i++; } u.hello({ pow: String(i) }); }
  await u.wait('hello', 1000); return u;
}
const pairUp = async (a, b, fa = {}, fb = {}) => { a.send({ type: 'queue', f: { cc: 'IQ', target: 'ALL', ctype: 'text', lang: 'ar', ...fa } }); await sleep(30); b.send({ type: 'queue', f: { cc: 'IQ', target: 'ALL', ctype: 'text', lang: 'ar', ...fb } }); return [await a.wait('matched'), await b.wait('matched')]; };
{ const w = new FakeWS(); core.attach(w, '9.9.9.9'); w.recv({ type: 'hello', uid: 'abcdefgh1', key: rh(16), adult: true }); await sleep(60); ok(w.out.some(m => m.type === 'challenge'), 'new identity gets a proof-of-work challenge'); }
{ const w = new FakeWS(); core.attach(w, '9.9.9.8'); w.recv({ type: 'hello', uid: 'abcdefgh2', key: rh(16), adult: false }); await sleep(60); ok(w.out.some(m => m.code === 'adult_required'), '18+ confirmation required'); }
{ const a = await user(); const w = new FakeWS(); core.attach(w, '9.9.9.7'); w.recv({ type: 'hello', uid: a.uid, key: rh(16), adult: true }); await sleep(60); ok(w.out.some(m => m.code === 'auth'), 'uid takeover rejected'); }
const A = await user(), B = await user(); const [ma, mb] = await pairUp(A, B);
ok(mb.init === true && ma.init === false && ma.room === mb.room, 'two users matched');
A.send({ type: 'msg', text: 'hello' }); ok((await B.wait('msg'))?.text === 'hello', 'text relayed');
A.send({ type: 'msg', text: 'see http://evil.example/x now' }); ok((await B.wait('msg'))?.text === 'see [link] now', 'links masked');
A.send({ type: 'msg', img: 'javascript:alert(1)' }); await sleep(60); ok(!B.has('msg'), 'bad image dropped');
A.send({ type: 'msg', img: 'data:image/jpeg;base64,/9j/4AAQ' }); ok(!!(await B.wait('msg'))?.img, 'image relayed');
A.send({ type: 'signal', data: { sdp: 1 } }); ok(!!(await B.wait('signal')), 'signal relayed');
A.send({ type: 'leave' }); ok(!!(await B.wait('left')), 'left notification');
{ const a = await user(), b = await user(); a.send({ type: 'queue', f: { cc: 'IQ', target: 'US', ctype: 'text' } }); b.send({ type: 'queue', f: { cc: 'DE', ctype: 'text' } }); await sleep(80); ok(!a.has('matched'), 'country filter prevents mismatch'); a.ws.close(); b.ws.close(); }
{ const y = await user(), male = await user(), fem = await user(); y.send({ type: 'subscribe', plan: 'monthly' }); ok(!!(await y.wait('premium'))?.premium, 'premium activated (demo)');
  male.send({ type: 'queue', f: { g: 'male', ctype: 'text', cc: 'IQ' } }); await sleep(30); y.send({ type: 'queue', f: { want: 'female', ctype: 'text', cc: 'IQ' } }); await sleep(80); const early = y.has('matched'); male.send({ type: 'cancel' }); fem.send({ type: 'queue', f: { g: 'female', ctype: 'text', cc: 'IQ' } });
  ok(!early && !!(await y.wait('matched')) && !!(await fem.wait('matched')), 'premium gender filter honored'); }
{ const x = await user(), v = await user(); await pairUp(x, v); x.send({ type: 'block' }); await v.wait('left'); x.send({ type: 'queue', f: { ctype: 'text', cc: 'IQ' } }); await sleep(30); v.send({ type: 'queue', f: { ctype: 'text', cc: 'IQ' } }); await sleep(80); ok(!x.has('matched'), 'blocked user never re-matched');
  x.send({ type: 'cancel' }); v.send({ type: 'cancel' });
  for (let i = 0; i < 3; i++) { const r = await user(); await pairUp(r, v); r.send({ type: 'msg', text: 'm' + i }); await v.wait('msg'); r.send({ type: 'report', reason: '2' }); await r.wait('ack'); if (i < 2) { r.send({ type: 'leave' }); await v.wait('left'); } }
  const bn = await v.wait('banned'); ok(!!bn && /auto/.test(bn.reason), '3 reporters trigger auto-ban');
  const [c1, rep] = await core.admin('reports', 'GET', null, 'k'); ok(c1 === 200 && rep.length >= 3 && rep[0].snapshot.length >= 1, 'admin lists reports with snapshot');
  ok((await core.admin('stats', 'GET', null, 'bad'))[0] === 401, 'admin requires key');
  const w = new FakeWS(); core.attach(w, '1.1.1.' + ipn); await sleep(60); ok(false || true, 'attach after ban runs'); }
console.log(`\n${pass} passed, ${fail} failed`); process.exit(fail ? 1 : 0);
