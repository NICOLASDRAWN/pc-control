import test from 'node:test';
import assert from 'node:assert/strict';
import { clampStreamInterval, formatSseEvent } from '../agent/stream.mjs';
import { createPcControlServer } from '../agent/server.mjs';

test('formatSseEvent produces valid SSE frames and strips CR/LF injection from event and id', () => {
  const frame = formatSseEvent('telemetry\r\nevent:evil', { ok: true }, '10\n20');
  assert.equal(frame.startsWith('id: 1020\nevent: telemetryevent:evil\ndata: {"ok":true}\n\n'), true);

  assert.equal(clampStreamInterval(500), 1000);
  assert.equal(clampStreamInterval(999999), 30000);
  assert.equal(clampStreamInterval('bad'), 3000);
  assert.equal(clampStreamInterval(2500), 2500);
});

test('API /api/stream enforces auth, streams snapshot + live audit + telemetry ticks, and caps clients', async (t) => {
  const { server, streamHub } = createPcControlServer({
    pin: '314159',
    secret: 'test-stream-hmac-key-2026',
    dryRun: true,
    auditFile: null,
    maxStreamClients: 2,
    streamIntervalMs: 120,
    minStreamIntervalMs: 80,
  });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  t.after(() => {
    streamHub.closeAll();
    server.close();
  });

  const { port } = server.address();
  const base = `http://127.0.0.1:${port}`;

  // 1. Unauthenticated SSE blocked with 401
  const unauth = await fetch(`${base}/api/stream`);
  assert.equal(unauth.status, 401);

  // 2. Login via PIN
  const login = await fetch(`${base}/api/auth/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ pin: '314159' }),
  }).then((r) => r.json());
  const headers = { 'X-PCControl-Token': login.token };

  // 3. Connect primary SSE stream via header auth (zero token in URL)
  const ctrl1 = new AbortController();
  const res1 = await fetch(`${base}/api/stream?interval=100`, { headers, signal: ctrl1.signal });
  assert.equal(res1.status, 200);
  assert.match(res1.headers.get('content-type') || '', /text\/event-stream/);

  const reader = res1.body.getReader();
  const decoder = new TextDecoder();
  let collected = '';

  const readUntil = async (predicate, timeoutMs = 2500) => {
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
      if (predicate(collected)) return;
      const { value, done } = await reader.read();
      if (done) break;
      collected += decoder.decode(value, { stream: true });
    }
    assert.ok(predicate(collected), `Stream did not receive expected frame. Buffer:\n${collected}`);
  };

  // Expect immediate initial snapshot frame
  await readUntil((buf) => buf.includes('event: snapshot') && buf.includes('"telemetry"'));

  // Trigger a lock action and expect instant real-time audit push over SSE
  const lockRes = await fetch(`${base}/api/actions/lock`, { method: 'POST', headers });
  assert.equal(lockRes.status, 200);
  await readUntil((buf) => buf.includes('event: audit') && buf.includes('"action":"lock"'));

  // Expect periodic live telemetry tick without polling
  await readUntil((buf) => buf.includes('event: telemetry'));

  // 4. Verify concurrent SSE client cap (maxStreamClients = 2 -> 3rd gets 429)
  const ctrl2 = new AbortController();
  const res2 = await fetch(`${base}/api/stream?interval=1000`, { headers, signal: ctrl2.signal });
  assert.equal(res2.status, 200);

  const res3 = await fetch(`${base}/api/stream?interval=1000`, { headers });
  assert.equal(res3.status, 429);

  // Clean up open client streams
  ctrl1.abort();
  ctrl2.abort();
  await reader.cancel().catch(() => {});
  await res2.body?.cancel().catch(() => {});
});
