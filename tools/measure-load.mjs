// Measures what a page load costs in Chrome: cold (empty cache) and warm, at
// normal speed and with the CPU slowed 4x. Used for section 6.4 of
// docs/system-design.md; run it again before deciding to shrink the WASM.
//
//   node tools/measure-load.mjs <base-url> <credentials-file> <path>...
//
// The credentials file has the username on line 1 and the password on line 2
// of a throwaway account on a test instance. Start a release build first
// (`cargo leptos build --release`), or the numbers mean nothing. Needs Node 22
// or later and Google Chrome; set CHROME to its path if it is not the macOS
// default.
import { spawn } from 'node:child_process';
import { readFileSync, mkdirSync, rmSync } from 'node:fs';
const [BASE, CREDS, ...PATHS] = process.argv.slice(2);
const PORT = 9372;
const CHROME = process.env.CHROME || '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome';
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const profile = (process.env.TMPDIR || '/tmp') + `/rfwt-measure-chrome-${PORT}`;
rmSync(profile, { recursive: true, force: true }); mkdirSync(profile, { recursive: true });
const child = spawn(CHROME, ['--headless=new', `--remote-debugging-port=${PORT}`, `--user-data-dir=${profile}`, '--no-first-run', '--disable-gpu', 'about:blank'], { stdio: 'ignore' });
let wsUrl;
for (let i = 0; i < 60 && !wsUrl; i++) { try { wsUrl = (await (await fetch(`http://127.0.0.1:${PORT}/json/version`)).json()).webSocketDebuggerUrl; } catch { await sleep(250); } }
const ws = new WebSocket(wsUrl); await new Promise((r) => (ws.onopen = r));
let id = 0; const waiting = new Map();
ws.onmessage = (ev) => { const m = JSON.parse(ev.data); if (m.id && waiting.has(m.id)) { waiting.get(m.id)(m.result ?? m.error); waiting.delete(m.id); } };
const raw = (method, params = {}, sessionId) => new Promise((res) => { const msg = { id: ++id, method, params, sessionId }; waiting.set(msg.id, res); ws.send(JSON.stringify(msg)); });
const { targetId } = await raw('Target.createTarget', { url: 'about:blank' });
const { sessionId: S } = await raw('Target.attachToTarget', { targetId, flatten: true });
const send = (m, p) => raw(m, p, S);
const ev = async (e) => (await send('Runtime.evaluate', { expression: e, returnByValue: true, awaitPromise: true })).result?.value;
await send('Page.enable'); await send('Runtime.enable'); await send('Network.enable'); await send('Performance.enable');
// Records when the WASM is ready and when the last long main-thread task ends.
await send('Page.addScriptToEvaluateOnNewDocument', { source: `
  window.__m = { longEnd: 0, longTotal: 0 };
  try { new PerformanceObserver((l) => { for (const e of l.getEntries()) { window.__m.longEnd = Math.max(window.__m.longEnd, e.startTime + e.duration); window.__m.longTotal += e.duration; } }).observe({ type: 'longtask', buffered: true }); } catch {}
  const orig = WebAssembly.instantiateStreaming;
  WebAssembly.instantiateStreaming = async function (...a) { const r = await orig.apply(this, a); window.__m.wasmReady = performance.now(); return r; };
` });
const [user, pass] = readFileSync(CREDS, 'utf8').trim().split('\n');
await send('Page.navigate', { url: BASE + '/login' });
for (let i = 0; i < 80 && !(await ev(`!!document.querySelector('#username')`)); i++) await sleep(250);
await ev(`(() => { document.querySelector('#username').value = ${JSON.stringify(user)}; document.querySelector('#password').value = ${JSON.stringify(pass)}; document.querySelector('#username').form.requestSubmit(); })()`);
for (let i = 0; i < 80 && (await ev(`!!document.querySelector('#username')`)); i++) await sleep(250);
const metric = async (name) => (await send('Performance.getMetrics')).metrics.find((m) => m.name === name).value;
const load = async (path, cold, rate) => {
  await send('Emulation.setCPUThrottlingRate', { rate });
  if (cold) await send('Network.clearBrowserCache');
  await send('Page.navigate', { url: 'about:blank' }); await sleep(300);
  const script0 = await metric('ScriptDuration'), task0 = await metric('TaskDuration');
  await send('Page.navigate', { url: BASE + path });
  let last = -1, steady = 0;
  for (let i = 0; i < 150 && steady < 8; i++) { await sleep(250); const c = await ev(`window.__m && window.__m.wasmReady ? document.body.querySelectorAll('*').length : -1`); steady = c === last && c > 0 ? steady + 1 : 0; last = c; }
  const r = await ev(`(() => { const w = performance.getEntriesByType('resource').find((e) => e.name.endsWith('.wasm')); const p = performance.getEntriesByType('paint').find((e) => e.name === 'first-contentful-paint'); return { paint: p ? Math.round(p.startTime) : null, wasmBytes: w ? w.transferSize : null, wasmFetched: w ? Math.round(w.responseEnd) : null, wasmReady: Math.round(window.__m.wasmReady), longEnd: Math.round(window.__m.longEnd), longTotal: Math.round(window.__m.longTotal) }; })()`);
  r.script = Math.round(((await metric('ScriptDuration')) - script0) * 1000);
  r.task = Math.round(((await metric('TaskDuration')) - task0) * 1000);
  return r;
};
console.log('page | cache | cpu | first paint | wasm bytes | wasm fetched | wasm ready | last long task ends | long tasks total | script | all main-thread work   (ms)');
for (const path of PATHS) for (const rate of [1, 4]) for (const cold of [true, false, false]) {
  const r = await load(path, cold, rate);
  console.log([path, cold ? 'cold' : 'warm', rate + 'x', r.paint, r.wasmBytes, r.wasmFetched, r.wasmReady, r.longEnd, r.longTotal, r.script, r.task].join(' | '));
}
ws.close(); child.kill();
// Chrome may still be writing its profile for a moment; leaving it behind is harmless.
try { rmSync(profile, { recursive: true, force: true }); } catch {}
