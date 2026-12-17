import test from 'node:test';
import assert from 'node:assert/strict';
import {
  APP_ALLOWLIST,
  isAllowedAppId,
  launchAllowedApp,
  listAllowedApps,
} from '../agent/launcher.mjs';
import { createPcControlServer } from '../agent/server.mjs';

test('isAllowedAppId strictly enforces hardcoded allowlist and blocks prototype/injection keys', () => {
  assert.equal(isAllowedAppId('chrome'), true);
  assert.equal(isAllowedAppId('vscode'), true);
  assert.equal(isAllowedAppId('spotify'), true);

  const blocked = [
    '',
    'cmd',
    'cmd.exe',
    'powershell',
    'chrome.exe',
    '../notepad',
    'calc && whoami',
    '__proto__',
    'constructor',
    'toString',
    'hasOwnProperty',
    null,
    undefined,
    123,
    {},
  ];
  for (const candidate of blocked) {
    assert.equal(isAllowedAppId(candidate), false, `Expected blocked appId: ${String(candidate)}`);
  }
});

test('listAllowedApps never exposes host filesystem paths over HTTP metadata', () => {
  const catalog = listAllowedApps({ dryRun: true });
  assert.equal(catalog.length, Object.keys(APP_ALLOWLIST).length);
  const serialized = JSON.stringify(catalog);
  assert.equal(/\.exe|C:\\|Users\\/i.test(serialized), false);
});

test('launchAllowedApp spawns detached binary with shell=false, zero args, and returns 404 when missing', () => {
  let spawnCall = null;
  const fakeSpawn = (exe, args, opts) => {
    spawnCall = { exe, args, opts };
    return { unref() {} };
  };

  const okRes = launchAllowedApp('notepad', {
    dryRun: false,
    platform: 'win32',
    env: { SystemRoot: 'C:\\Windows' },
    existsSync: (p) => p.endsWith('notepad.exe'),
    spawnFn: fakeSpawn,
  });

  assert.equal(okRes.ok, true);
  assert.equal(okRes.simulated, false);
  assert.ok(spawnCall);
  assert.ok(spawnCall.exe.endsWith('notepad.exe'));
  assert.deepEqual(spawnCall.args, []);
  assert.equal(spawnCall.opts.shell, false);
  assert.equal(spawnCall.opts.detached, true);

  const missingRes = launchAllowedApp('spotify', {
    dryRun: false,
    platform: 'win32',
    env: {},
    existsSync: () => false,
    spawnFn: fakeSpawn,
  });
  assert.equal(missingRes.ok, false);
  assert.equal(missingRes.status, 404);
});

test('API /api/launcher requires auth, lists allowlist, launches approved apps, and rejects arbitrary commands', async (t) => {
  const { server } = createPcControlServer({
    pin: '482610',
    secret: 'test-launcher-hmac-secret-thirty-two-bytes',
    dryRun: true,
    auditFile: null,
  });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  t.after(() => server.close());

  const { port } = server.address();
  const base = `http://127.0.0.1:${port}`;

  // 1. Unauthenticated blocked
  assert.equal((await fetch(`${base}/api/launcher`)).status, 401);
  assert.equal(
    (await fetch(`${base}/api/launcher`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ appId: 'chrome' }),
    })).status,
    401,
  );

  // 2. Authenticate
  const login = await fetch(`${base}/api/auth/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ pin: '482610' }),
  }).then((r) => r.json());
  const headers = {
    'Content-Type': 'application/json',
    'X-PCControl-Token': login.token,
  };

  // 3. List allowlisted apps
  const listRes = await fetch(`${base}/api/launcher`, { headers });
  assert.equal(listRes.status, 200);
  const listData = await listRes.json();
  assert.equal(listData.ok, true);
  assert.ok(listData.apps.some((a) => a.id === 'vscode' && a.available === true));

  // 4. Launch allowlisted app
  const launchOk = await fetch(`${base}/api/launcher`, {
    method: 'POST',
    headers,
    body: JSON.stringify({ appId: 'vscode' }),
  });
  assert.equal(launchOk.status, 200);
  const launchData = await launchOk.json();
  assert.equal(launchData.ok, true);
  assert.equal(launchData.appId, 'vscode');

  // 5. Reject arbitrary executable & prototype pollution keys
  for (const evil of ['cmd.exe /c calc', 'powershell', 'constructor', '__proto__']) {
    const bad = await fetch(`${base}/api/launcher`, {
      method: 'POST',
      headers,
      body: JSON.stringify({ appId: evil }),
    });
    assert.equal(bad.status, 400);
  }

  // 6. Audit records both ok and denied attempts
  const audit = await fetch(`${base}/api/audit`, { headers }).then((r) => r.json());
  const blob = JSON.stringify(audit.entries);
  assert.match(blob, /launcher:vscode/);
  assert.match(blob, /"status":"denied"/);
});
