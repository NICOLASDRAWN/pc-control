import test from 'node:test';
import assert from 'node:assert/strict';
import {
  extractSafeUrl,
  MAX_CLIPBOARD_BYTES,
  validateClipboardText,
} from '../agent/clipboard.mjs';
import { createPcControlServer } from '../agent/server.mjs';

test('validateClipboardText accepts UTF-8 & preserves shell metacharacters as literal data', () => {
  const sample = 'Hola Nicolás — $(calc.exe) `whoami` "comillas"';
  const res = validateClipboardText(sample);
  assert.equal(res.ok, true);
  assert.equal(res.text, sample);
  assert.equal(res.bytes, Buffer.byteLength(sample, 'utf8'));
});

test('validateClipboardText rejects empty, non-string, null bytes, and >16 KB payloads', () => {
  assert.equal(validateClipboardText('   \n\t ').ok, false);
  assert.equal(validateClipboardText(12345).ok, false);
  assert.equal(validateClipboardText('hola\0mundo').ok, false);

  const huge = 'A'.repeat(MAX_CLIPBOARD_BYTES + 10);
  const bigRes = validateClipboardText(huge);
  assert.equal(bigRes.ok, false);
  assert.equal(bigRes.status, 413);
});

test('extractSafeUrl allows only http(s) links and blocks dangerous schemes', () => {
  assert.equal(extractSafeUrl('https://github.com/NICOLASDRAWN/pc-control'), 'https://github.com/NICOLASDRAWN/pc-control');
  assert.equal(extractSafeUrl('  http://example.com/test?a=1  '), 'http://example.com/test?a=1');
  assert.equal(extractSafeUrl('javascript:alert(1)'), null);
  assert.equal(extractSafeUrl('data:text/html,<script>alert(1)</script>'), null);
  assert.equal(extractSafeUrl('file:///C:/Windows/win.ini'), null);
  assert.equal(extractSafeUrl('nota normal sin enlace'), null);
});

test('API /api/clipboard enforces auth, supports bidirectional round-trip, and never leaks content to audit', async (t) => {
  const { server } = createPcControlServer({
    pin: '246810',
    secret: 'test-clipboard-hmac-key-2026',
    dryRun: true,
    auditFile: null,
  });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  t.after(() => server.close());

  const { port } = server.address();
  const base = `http://127.0.0.1:${port}`;

  // 1. Unauthenticated requests rejected with 401
  const unauthGet = await fetch(`${base}/api/clipboard`);
  assert.equal(unauthGet.status, 401);
  const unauthPost = await fetch(`${base}/api/clipboard`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ text: 'bloqueado' }),
  });
  assert.equal(unauthPost.status, 401);

  // 2. Authenticate with PIN
  const loginRes = await fetch(`${base}/api/auth/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ pin: '246810' }),
  });
  const loginData = await loginRes.json();
  assert.equal(loginRes.status, 200);
  const authHeaders = {
    'Content-Type': 'application/json',
    'X-PCControl-Token': loginData.token,
  };

  // 3. Push text with URL & sensitive marker -> pull back identically
  const payloadText = 'https://github.com/NICOLASDRAWN/pc-control';
  const pushRes = await fetch(`${base}/api/clipboard`, {
    method: 'POST',
    headers: authHeaders,
    body: JSON.stringify({ text: payloadText }),
  });
  const pushData = await pushRes.json();
  assert.equal(pushRes.status, 200);
  assert.equal(pushData.ok, true);
  assert.equal(pushData.url, payloadText);

  const pullRes = await fetch(`${base}/api/clipboard`, { headers: authHeaders });
  const pullData = await pullRes.json();
  assert.equal(pullRes.status, 200);
  assert.equal(pullData.text, payloadText);
  assert.equal(pullData.url, payloadText);
  assert.equal(pullData.truncated, false);

  // 4. Reject oversized clipboard write with 413
  const bigRes = await fetch(`${base}/api/clipboard`, {
    method: 'POST',
    headers: authHeaders,
    body: JSON.stringify({ text: 'X'.repeat(MAX_CLIPBOARD_BYTES + 200) }),
  });
  assert.equal(bigRes.status, 413);

  // 5. Clear clipboard -> pull returns empty string
  const delRes = await fetch(`${base}/api/clipboard`, {
    method: 'DELETE',
    headers: authHeaders,
  });
  assert.equal(delRes.status, 200);

  const pullAfter = await fetch(`${base}/api/clipboard`, { headers: authHeaders }).then((r) => r.json());
  assert.equal(pullAfter.text, '');
  assert.equal(pullAfter.bytes, 0);

  // 6. Audit log must record actions WITHOUT storing clipboard text
  const auditRes = await fetch(`${base}/api/audit`, { headers: authHeaders }).then((r) => r.json());
  const auditBlob = JSON.stringify(auditRes.entries);
  assert.match(auditBlob, /clipboard_write/);
  assert.match(auditBlob, /clipboard_read/);
  assert.match(auditBlob, /clipboard_clear/);
  assert.equal(auditBlob.includes(payloadText), false);
});
