import { spawn } from 'node:child_process';
import { readFileSync, writeFileSync, mkdirSync, rmSync, existsSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const CHROME = process.env.CITADEL_CHROME || '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome';
const PORT = Number(process.env.CITADEL_CDP_PORT || 9333);
const WIDTH = Number(process.env.CITADEL_UI_WIDTH || 1440);
const HEIGHT = Number(process.env.CITADEL_UI_HEIGHT || 1400);
const BASE = (process.env.CITADEL_CONTROL_URL || 'http://127.0.0.1:8787').replace(/\/$/, '');
const TOKEN_FILE = process.env.CITADEL_TOKEN_FILE || `${ROOT}/.citadel-data/admin_token`;
const token = readFileSync(TOKEN_FILE, 'utf8').trim();
const profile = `${ROOT}/.cache/chrome-cdp-${Date.now()}`;
const SHOT_DIR = `${ROOT}/.cache/ui-smoke`;
mkdirSync(SHOT_DIR, { recursive: true });
if (!existsSync(CHROME)) throw new Error(`Chrome not found at ${CHROME}; set CITADEL_CHROME to a Chromium binary.`);
const errors = [];
const chrome = spawn(CHROME, [
  '--headless=new', '--no-sandbox', '--disable-gpu', '--disable-crash-reporter', '--disable-breakpad',
  '--no-first-run', '--no-default-browser-check', '--disable-background-networking', '--disable-extensions',
  '--hide-scrollbars', `--user-data-dir=${profile}`, `--remote-debugging-port=${PORT}`, `--window-size=${WIDTH},${HEIGHT}`, 'about:blank',
], { stdio: 'ignore' });

async function getJson(pathname) {
  const res = await fetch(`http://127.0.0.1:${PORT}${pathname}`);
  if (!res.ok) throw new Error(`CDP HTTP ${res.status}`);
  return res.json();
}

async function waitForChrome() {
  for (let i = 0; i < 80; i += 1) {
    try {
      const targets = await getJson('/json/list');
      if (targets.length) return targets;
    } catch {}
    await sleep(200);
  }
  throw new Error('Chrome did not open the debugging port');
}

let socket;
let nextId = 1;
const pending = new Map();

function cdp(method, params = {}) {
  return new Promise((resolve, reject) => {
    const id = nextId++;
    pending.set(id, { resolve, reject });
    socket.send(JSON.stringify({ id, method, params }));
  });
}

async function evaluate(expression) {
  const result = await cdp('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true });
  if (result.exceptionDetails) {
    throw new Error(result.exceptionDetails.exception?.description || result.exceptionDetails.text);
  }
  return result.result?.value;
}

async function shot(name) {
  const { data } = await cdp('Page.captureScreenshot', { format: 'png', captureBeyondViewport: false });
  writeFileSync(`${SHOT_DIR}/${name}`, Buffer.from(data, 'base64'));
}

try {
  const targets = await waitForChrome();
  const page = targets.find((target) => target.type === 'page');
  socket = new WebSocket(page.webSocketDebuggerUrl);
  await new Promise((resolve, reject) => {
    socket.addEventListener('open', resolve, { once: true });
    socket.addEventListener('error', reject, { once: true });
  });
  socket.addEventListener('message', (event) => {
    const message = JSON.parse(event.data);
    if (message.id && pending.has(message.id)) {
      const { resolve, reject } = pending.get(message.id);
      pending.delete(message.id);
      if (message.error) reject(new Error(message.error.message));
      else resolve(message.result || {});
    } else if (message.method === 'Runtime.exceptionThrown') {
      errors.push(`exception: ${message.params.exceptionDetails.exception?.description || message.params.exceptionDetails.text}`);
    } else if (message.method === 'Log.entryAdded' && ['error', 'warning'].includes(message.params.entry.level)) {
      errors.push(`log ${message.params.entry.level}: ${message.params.entry.text}`);
    }
  });
  await cdp('Runtime.enable');
  await cdp('Log.enable');
  await cdp('Page.enable');
  await cdp('Emulation.setDeviceMetricsOverride', { width: WIDTH, height: HEIGHT, deviceScaleFactor: 1, mobile: false });
  await cdp('Page.navigate', { url: `${BASE}/#token=${encodeURIComponent(token)}` });

  let ready = false;
  for (let i = 0; i < 60; i += 1) {
    await sleep(250);
    ready = await evaluate('Boolean(document.getElementById("app") && !document.getElementById("app").hidden)');
    if (ready) break;
  }
  await sleep(600);
  const summary = await evaluate(`(() => ({
    title: document.title,
    appHidden: document.getElementById('app').hidden,
    loginHidden: document.getElementById('loginScreen').hidden,
    navItems: document.querySelectorAll('.nav-item[data-view]').length,
    kpiValues: [...document.querySelectorAll('.kpi-value')].map((node) => node.textContent),
    pipelineItems: document.querySelectorAll('#pipelineGrid .pipeline-item').length,
    alertRows: document.querySelectorAll('#alertsBody tr').length,
    eventRows: document.querySelectorAll('#eventsBody tr').length,
    chartSvg: Boolean(document.querySelector('#trafficChart svg')),
    nodeRows: document.querySelectorAll('#nodesBody tr').length,
    fleetRole: document.getElementById('roleBadge').hidden ? 'standalone' : document.getElementById('roleBadge').textContent.toLowerCase(),
    hash: location.hash,
    role: document.body.dataset.role || ''
  }))()`);
  await shot('overview-live.png');
  console.log(JSON.stringify({ step: 'overview', ...summary }));

  const views = ['nodes', 'alerts', 'traffic', 'blocklist', 'policies', 'integrity', 'integrations'];
  const visibility = [];
  for (const view of views) {
    await evaluate(`document.querySelector('.nav-item[data-view="${view}"]').click(); true`);
    await sleep(350);
    const visible = await evaluate(`!document.querySelector('[data-view-panel="${view}"]').hidden`);
    visibility.push({ view, visible });
    console.log(JSON.stringify({ step: 'view', view, visible }));
    await shot(`view-${view}.png`);
  }

  const alertRows = await evaluate('document.querySelectorAll("#alertsBody tr").length');
  if (alertRows > 0) {
    await evaluate('document.querySelector("#alertsBody [data-open-alert]").click(); true');
    await sleep(300);
    await shot('alert-drawer.png');
    console.log(JSON.stringify({ step: 'alert-drawer', visible: await evaluate('!document.getElementById("alertDrawerBackdrop").hidden') }));
    await evaluate('document.getElementById("alertCancel").click(); true');
  }

  const demo = await evaluate('Boolean(document.querySelector("#demoTools") && !document.querySelector("#demoTools").hidden)');
  if (demo) {
    await evaluate('document.querySelector(".nav-item[data-view=\\"integrations\\"]").click(); true');
    await sleep(150);
    await evaluate('document.querySelector("[data-drill=normal]").click(); true');
    await sleep(900);
    const text = await evaluate('document.getElementById("drillResult").innerText');
    console.log(JSON.stringify({ step: 'demo-drill', text: text.slice(0, 180) }));
  }

  console.log(JSON.stringify({ errors }, null, 2));
  if (summary.appHidden || !summary.loginHidden || summary.navItems !== 8 || summary.pipelineItems !== 6
      || !summary.chartSvg || visibility.some((item) => !item.visible) || errors.length > 0) {
    process.exitCode = 1;
  } else {
    console.log('UI_CHECK_OK');
  }
} catch (error) {
  console.error('UI_CHECK_FAILED', error.stack || error);
  process.exitCode = 1;
} finally {
  try { socket?.close(); } catch {}
  chrome.kill('SIGTERM');
  await sleep(600);
  try { rmSync(profile, { recursive: true, force: true }); } catch {}
}
