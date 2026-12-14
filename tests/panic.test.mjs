import test from 'node:test';
import assert from 'node:assert/strict';
import { executePanicSequence, normalizePanicOptions } from '../agent/panic.mjs';
import { createPcControlServer } from '../agent/server.mjs';

test('normalizePanicOptions enforces mandatory lockWorkstation even if caller passes false', () => {
  const defaults = normalizePanicOptions();
  assert.equal(defaults.muteAudio, true);
  assert.equal(defaults.minimizeWindows, true);
  assert.equal(defaults.clearClipboard, true);
  assert.equal(defaults.displayOff, false);
  assert.equal(defaults.lockWorkstation, true);

  const tampered = normalizePanicOptions({
    lockWorkstation: false,
    clearClipboard: false,
    displayOff: true,
  });
  assert.equal(tampered.lockWorkstation, true);
  assert.equal(tampered.clearClipboard, false);
  assert.equal(tampered.displayOff, true);
});

test('executePanicSequence isolates non-critical failures and ALWAYS executes lockWorkstation', async () => {
  const order = [];
  const res = await executePanicSequence({
    dryRun: true,
    options: { muteAudio: true, minimizeWindows: true, clearClipboard: true, displayOff: false },
    handlers: {
      muteAudio: async () => {
        order.push('mute');
        return 'muted';
      },
      minimizeWindows: async () => {
        order.push('minimize_fail');
        throw new Error('shell_com_busy');
      },
      clearClipboard: async () => {
        order.push('clipboard');
        return 'cleared';
      },
      lockWorkstation: async () => {
        order.push('lock');
        return 'locked';
      },
      displayOff: async () => {
        order.push('display_off');
        return 'off';
      },
    },
  });

  assert.equal(res.ok, true);
  assert.equal(res.partial, true);
  assert.deepEqual(order, ['mute', 'minimize_fail', 'clipboard', 'lock']);
  assert.equal(res.steps.find((s) => s.id === 'minimize_windows')?.status, 'error');
  assert.equal(res.steps.find((s) => s.id === 'lock_workstation')?.status, 'ok');
  assert.equal(res.steps.find((s) => s.id === 'display_off')?.status, 'skipped');
});

test('API /api/actions/panic requires auth, wipes clipboard, runs atomic steps, and logs audit', async (t) => {
  const { server } = createPcControlServer({
    pin: '778899',
    secret: 'test-panic-hmac-key-2026',
    dryRun: true,
    auditFile: null,
  });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  t.after(() => server.close());

  const { port } = server.address();
  const base = `http://127.0.0.1:${port}`;

  // 1. Unauthenticated blocked
  const unauth = await fetch(`${base}/api/actions/panic`, { method: 'POST' });
  assert.equal(unauth.status, 401);

  // 2. Authenticate
  const login = await fetch(`${base}/api/auth/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ pin: '778899' }),
  }).then((r) => r.json());
  const headers = {
    'Content-Type': 'application/json',
    'X-PCControl-Token': login.token,
  };

  // 3. Seed clipboard with sensitive text, then trigger default Panic Mode
  await fetch(`${base}/api/clipboard`, {
    method: 'POST',
    headers,
    body: JSON.stringify({ text: 'nota-privada-temporal' }),
  });

  const panicRes = await fetch(`${base}/api/actions/panic`, {
    method: 'POST',
    headers,
    body: JSON.stringify({}),
  });
  assert.equal(panicRes.status, 200);
  const panicData = await panicRes.json();
  assert.equal(panicData.ok, true);
  assert.equal(panicData.steps.find((s) => s.id === 'mute_audio')?.status, 'ok');
  assert.equal(panicData.steps.find((s) => s.id === 'minimize_windows')?.status, 'ok');
  assert.equal(panicData.steps.find((s) => s.id === 'clear_clipboard')?.status, 'ok');
  assert.equal(panicData.steps.find((s) => s.id === 'lock_workstation')?.status, 'ok');
  assert.equal(panicData.steps.find((s) => s.id === 'display_off')?.status, 'skipped');

  // Verify clipboard was wiped cleanly
  const clipAfter = await fetch(`${base}/api/clipboard`, { headers }).then((r) => r.json());
  assert.equal(clipAfter.text, '');

  // 4. Trigger Panic Mode with displayOff=true and clearClipboard=false
  await fetch(`${base}/api/clipboard`, {
    method: 'POST',
    headers,
    body: JSON.stringify({ text: 'conservar-este-texto' }),
  });
  const panic2 = await fetch(`${base}/api/actions/panic`, {
    method: 'POST',
    headers,
    body: JSON.stringify({ clearClipboard: false, displayOff: true }),
  }).then((r) => r.json());
  assert.equal(panic2.ok, true);
  assert.equal(panic2.steps.find((s) => s.id === 'clear_clipboard')?.status, 'skipped');
  assert.equal(panic2.steps.find((s) => s.id === 'display_off')?.status, 'ok');

  const clipKept = await fetch(`${base}/api/clipboard`, { headers }).then((r) => r.json());
  assert.equal(clipKept.text, 'conservar-este-texto');

  // 5. Audit records panic_privacy
  const audit = await fetch(`${base}/api/audit`, { headers }).then((r) => r.json());
  assert.match(JSON.stringify(audit.entries), /panic_privacy/);
});
