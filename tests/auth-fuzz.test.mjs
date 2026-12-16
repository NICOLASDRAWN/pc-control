import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { AuthManager } from '../agent/auth.mjs';
import { createPcControlServer } from '../agent/server.mjs';

function signRaw(payloadObj, secret) {
  const encoded = Buffer.from(JSON.stringify(payloadObj), 'utf8').toString('base64url');
  const sig = crypto.createHmac('sha256', secret).update(encoded).digest('base64url');
  return `${encoded}.${sig}`;
}

test('AuthManager rejects fuzzed and malformed token inputs safely', () => {
  const auth = new AuthManager({
    pin: '654321',
    secret: 'fuzz-secret-key-at-least-thirty-two-bytes-long',
  });

  const validToken = auth.issueToken({ ip: '127.0.0.1' });
  assert.equal(auth.verifyToken(validToken).valid, true);

  const malformedCorpus = [
    '',
    ' ',
    null,
    undefined,
    123456,
    {},
    ['a.b'],
    'no-dot-at-all',
    'a.b.c',
    '.onlysig',
    'onlybody.',
    `${validToken} `,
    `${validToken}\r\nX-Injected: 1`,
    `${validToken}\0`,
    'inv@lid!.chars$',
    'A'.repeat(1200) + '.' + 'B'.repeat(43),
    validToken.slice(0, -1) + (validToken.endsWith('A') ? 'B' : 'A'),
    validToken.slice(0, -4),
  ];

  for (const sample of malformedCorpus) {
    const res = auth.verifyToken(sample);
    assert.equal(res.valid, false, `Expected fuzzed token to fail: ${String(sample).slice(0, 40)}`);
  }
});

test('AuthManager rejects signed tokens with invalid claims, wrong sub, future iat, or expired exp', () => {
  let fakeNow = 1_700_000_000_000;
  const secret = 'claims-secret-key-at-least-thirty-two-bytes-long';
  const auth = new AuthManager({
    pin: '654321',
    secret,
    ttlMs: 10_000,
    nowFn: () => fakeNow,
  });

  // Malicious signed payloads
  assert.equal(auth.verifyToken(signRaw(null, secret)).reason, 'corrupt');
  assert.equal(auth.verifyToken(signRaw(['not', 'obj'], secret)).reason, 'corrupt');
  assert.equal(auth.verifyToken(signRaw('string', secret)).reason, 'corrupt');
  assert.equal(
    auth.verifyToken(signRaw({ sub: 'admin-impersonator', jti: '0123456789abcdef', iat: fakeNow, exp: fakeNow + 5000 }, secret)).reason,
    'invalid_sub',
  );
  assert.equal(
    auth.verifyToken(signRaw({ sub: 'pc-control-owner', jti: 'short', iat: fakeNow, exp: fakeNow + 5000 }, secret)).reason,
    'missing_jti',
  );
  assert.equal(
    auth.verifyToken(signRaw({ sub: 'pc-control-owner', jti: '0123456789abcdef', iat: fakeNow, exp: '99999999999999' }, secret)).reason,
    'corrupt',
  );
  assert.equal(
    auth.verifyToken(signRaw({ sub: 'pc-control-owner', jti: '0123456789abcdef', iat: fakeNow + 120_000, exp: fakeNow + 200_000 }, secret)).reason,
    'future_iat',
  );

  // Deterministic TTL expiration boundary
  const token = auth.issueToken({ ip: '127.0.0.1' });
  fakeNow += 10_000;
  assert.equal(auth.verifyToken(token).valid, true);
  fakeNow += 1;
  const expired = auth.verifyToken(token);
  assert.equal(expired.valid, false);
  assert.equal(expired.reason, 'expired');
});

test('AuthManager bounds IP attempt buckets and resists PIN type-confusion fuzzing', () => {
  const auth = new AuthManager({
    pin: '884422',
    secret: 'bucket-secret-key-at-least-thirty-two-bytes-long',
  });

  // Type confusion candidates must all fail and increment rate limit
  const badPins = [null, undefined, {}, ['884422'], 884422];
  let lastStatus = 0;
  for (const cand of badPins) {
    lastStatus = auth.verifyPin(cand, '198.51.100.9').status;
  }
  assert.equal(lastStatus, 429);

  // Flood > 2100 distinct IPs and verify map stays bounded
  for (let i = 0; i < 2150; i++) {
    auth.verifyPin('000000', `198.51.${Math.floor(i / 256)}.${i % 256}`);
  }
  assert.ok(auth.attempts.size <= 2000, `Expected bounded attempts map, got ${auth.attempts.size}`);
});

test('HTTP Auth lifecycle: token rotation anti-replay, server-side logout revocation, and HTML CSP', async (t) => {
  let clock = Date.now();
  const { server } = createPcControlServer({
    pin: '909090',
    secret: 'http-auth-fuzz-secret-key-thirty-two-bytes',
    dryRun: true,
    auditFile: null,
    ttlMs: 60_000,
    nowFn: () => clock,
  });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  t.after(() => server.close());

  const { port } = server.address();
  const base = `http://127.0.0.1:${port}`;

  // 1. Static HTML includes strict CSP
  const htmlRes = await fetch(`${base}/`);
  assert.equal(htmlRes.status, 200);
  assert.match(htmlRes.headers.get('content-security-policy') || '', /default-src 'self'/);

  // 2. Login -> Token T1
  const login = await fetch(`${base}/api/auth/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ pin: '909090' }),
  }).then((r) => r.json());
  const t1 = login.token;
  assert.ok(t1);

  // 3. Rotate T1 -> T2; T1 must immediately be rejected as revoked (anti-replay)
  const rotRes = await fetch(`${base}/api/auth/rotate`, {
    method: 'POST',
    headers: { 'X-PCControl-Token': t1 },
  });
  assert.equal(rotRes.status, 200);
  const rotData = await rotRes.json();
  const t2 = rotData.token;
  assert.ok(t2 && t2 !== t1);

  const replayT1 = await fetch(`${base}/api/telemetry`, { headers: { 'X-PCControl-Token': t1 } });
  assert.equal(replayT1.status, 401);
  assert.equal((await replayT1.json()).reason, 'revoked');

  const reRotateT1 = await fetch(`${base}/api/auth/rotate`, {
    method: 'POST',
    headers: { 'X-PCControl-Token': t1 },
  });
  assert.equal(reRotateT1.status, 401);

  // T2 works cleanly
  const okT2 = await fetch(`${base}/api/telemetry`, { headers: { 'X-PCControl-Token': t2 } });
  assert.equal(okT2.status, 200);

  // 4. Server-side Logout revokes T2 immediately across REST and SSE endpoints
  const outRes = await fetch(`${base}/api/auth/logout`, {
    method: 'POST',
    headers: { 'X-PCControl-Token': t2 },
  });
  assert.equal(outRes.status, 200);

  const replayT2Rest = await fetch(`${base}/api/telemetry`, { headers: { 'X-PCControl-Token': t2 } });
  assert.equal(replayT2Rest.status, 401);
  assert.equal((await replayT2Rest.json()).reason, 'revoked');

  const replayT2Sse = await fetch(`${base}/api/stream`, { headers: { 'X-PCControl-Token': t2 } });
  assert.equal(replayT2Sse.status, 401);

  // 5. Login -> Token T3, advance clock past TTL -> expires cleanly
  const login3 = await fetch(`${base}/api/auth/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ pin: '909090' }),
  }).then((r) => r.json());
  clock += 61_000;
  const expiredRes = await fetch(`${base}/api/telemetry`, {
    headers: { 'X-PCControl-Token': login3.token },
  });
  assert.equal(expiredRes.status, 401);
  assert.equal((await expiredRes.json()).reason, 'expired');
});
