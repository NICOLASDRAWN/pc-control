import { describe, it, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { createPcControlServer } from '../agent/server.mjs';

let server;
let baseUrl;

before(async () => {
  const app = createPcControlServer({
    pin: '482910',
    secret: 'test-secret-key-minimum-32-characters-long-ok',
    dryRun: true,
    auditFile: null,
  });
  server = app.server;
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  baseUrl = `http://127.0.0.1:${port}`;
});

after(async () => {
  await new Promise((resolve) => server.close(resolve));
});

describe('PC-Control Security & Core API', () => {
  it('exposes /api/health without authentication', async () => {
    const res = await fetch(`${baseUrl}/api/health`);
    assert.equal(res.status, 200);
    const body = await res.json();
    assert.equal(body.status, 'ok');
    assert.equal(body.dryRun, true);
  });

  it('blocks unauthenticated access to telemetry and lock actions', async () => {
    const tel = await fetch(`${baseUrl}/api/telemetry`);
    assert.equal(tel.status, 401);

    const lock = await fetch(`${baseUrl}/api/actions/lock`, { method: 'POST' });
    assert.equal(lock.status, 401);
  });

  it('rejects tampered HMAC session tokens', async () => {
    const loginRes = await fetch(`${baseUrl}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ pin: '482910' }),
    });
    assert.equal(loginRes.status, 200);
    const { token } = await loginRes.json();
    assert.ok(token.includes('.'));

    const tampered = `${token.slice(0, -4)}AAAA`;
    const res = await fetch(`${baseUrl}/api/telemetry`, {
      headers: { 'X-PCControl-Token': tampered },
    });
    assert.equal(res.status, 401);
  });

  it('authenticates with valid PIN and runs telemetry, lock, windows, and media allowlist', async () => {
    const loginRes = await fetch(`${baseUrl}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ pin: '482910' }),
    });
    const { token } = await loginRes.json();
    const headers = {
      'Content-Type': 'application/json',
      'X-PCControl-Token': token,
    };

    const tel = await fetch(`${baseUrl}/api/telemetry`, { headers }).then((r) => r.json());
    assert.equal(tel.ok, true);
    assert.ok(tel.telemetry.memory.totalGb > 0);

    const lock = await fetch(`${baseUrl}/api/actions/lock`, { method: 'POST', headers }).then((r) => r.json());
    assert.equal(lock.ok, true);
    assert.equal(lock.simulated, true);

    const wins = await fetch(`${baseUrl}/api/actions/windows`, { headers }).then((r) => r.json());
    assert.equal(wins.ok, true);
    assert.ok(Array.isArray(wins.windows));

    const badMedia = await fetch(`${baseUrl}/api/actions/media`, {
      method: 'POST',
      headers,
      body: JSON.stringify({ command: 'rm_rf' }),
    });
    assert.equal(badMedia.status, 400);

    const pairingUnauth = await fetch(`${baseUrl}/api/pairing`);
    assert.equal(pairingUnauth.status, 401);

    const pairing = await fetch(`${baseUrl}/api/pairing`, { headers }).then((r) => r.json());
    assert.equal(pairing.ok, true);
    assert.match(pairing.qrSvg, /^<svg /);
  });

  it('locks out brute-force PIN attempts after 5 failures (HTTP 429)', async () => {
    for (let i = 0; i < 4; i++) {
      const r = await fetch(`${baseUrl}/api/auth/login`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ pin: '999999' }),
      });
      assert.equal(r.status, 401);
    }
    const fifth = await fetch(`${baseUrl}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ pin: '999999' }),
    });
    assert.equal(fifth.status, 429);
  });

  it('serves the Mobile PWA shell and manifest cleanly', async () => {
    const html = await fetch(`${baseUrl}/`);
    assert.equal(html.status, 200);
    assert.match(await html.text(), /PC-CONTROL/);

    const manifest = await fetch(`${baseUrl}/manifest.webmanifest`);
    assert.equal(manifest.status, 200);
    const json = await manifest.json();
    assert.equal(json.display, 'standalone');
  });
});
