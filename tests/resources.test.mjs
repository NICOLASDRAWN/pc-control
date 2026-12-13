import test from 'node:test';
import assert from 'node:assert/strict';
import {
  clampProcessLimit,
  evaluateMemoryAlert,
  normalizeSortBy,
  parseNvidiaSmiCsv,
  parseTopProcessesJson,
} from '../agent/resources.mjs';
import { createPcControlServer } from '../agent/server.mjs';

test('parseNvidiaSmiCsv parses NVIDIA RTX telemetry including [N/A] power gracefully', () => {
  const gpu = parseNvidiaSmiCsv('NVIDIA GeForce RTX 3050 Laptop GPU, 42, 1536, 4096, 61, 34.25\n');
  assert.equal(gpu.available, true);
  assert.equal(gpu.name, 'NVIDIA GeForce RTX 3050 Laptop GPU');
  assert.equal(gpu.utilizationPercent, 42);
  assert.equal(gpu.vramUsedMb, 1536);
  assert.equal(gpu.vramTotalMb, 4096);
  assert.equal(gpu.vramUsedPercent, 37.5);
  assert.equal(gpu.temperatureC, 61);
  assert.equal(gpu.powerWatts, 34.3);

  const noPower = parseNvidiaSmiCsv('NVIDIA GeForce RTX 3050, 10, 512, 4096, 48, [N/A]');
  assert.equal(noPower.available, true);
  assert.equal(noPower.powerWatts, null);

  assert.equal(parseNvidiaSmiCsv('').available, false);
  assert.equal(parseNvidiaSmiCsv('invalid,csv').available, false);
});

test('parseTopProcessesJson normalizes arrays/single objects, sorts safely, and clamps limit', () => {
  const sample = JSON.stringify([
    { pid: 10, name: 'node', memoryMb: 250.4, cpuSeconds: 180.5 },
    { pid: 20, name: 'chrome', memoryMb: 1200.0, cpuSeconds: 45.2 },
    { pid: 30, name: 'Code', memoryMb: 800.1, cpuSeconds: 95.0 },
  ]);

  const byRam = parseTopProcessesJson(sample, { limit: 2, sortBy: 'memory' });
  assert.equal(byRam.length, 2);
  assert.equal(byRam[0].name, 'chrome');
  assert.equal(byRam[1].name, 'Code');

  const byCpu = parseTopProcessesJson(sample, { limit: 2, sortBy: 'cpu' });
  assert.equal(byCpu[0].name, 'node');
  assert.equal(byCpu[1].name, 'Code');

  const single = parseTopProcessesJson(JSON.stringify({ Id: 99, ProcessName: 'dwm', memoryMb: 90, cpuSeconds: 12 }));
  assert.equal(single.length, 1);
  assert.equal(single[0].pid, 99);
  assert.equal(single[0].name, 'dwm');

  assert.deepEqual(parseTopProcessesJson('{broken-json'), []);
  assert.equal(clampProcessLimit(999), 20);
  assert.equal(clampProcessLimit(-5), 8);
  assert.equal(normalizeSortBy('CPU'), 'cpu');
  assert.equal(normalizeSortBy('drop_table'), 'memory');
});

test('evaluateMemoryAlert classifies ok, warn, and critical RAM thresholds accurately', () => {
  assert.equal(evaluateMemoryAlert({ usedPercent: 58, freeGb: 6.7 }).level, 'ok');
  assert.equal(evaluateMemoryAlert({ usedPercent: 85, freeGb: 2.3 }).level, 'warn');
  assert.equal(evaluateMemoryAlert({ usedPercent: 93, freeGb: 1.1 }).level, 'critical');
});

test('API /api/resources enforces auth, returns GPU/RAM/top processes, and logs audit', async (t) => {
  const { server } = createPcControlServer({
    pin: '135790',
    secret: 'test-resources-hmac-key-2026',
    dryRun: true,
    auditFile: null,
  });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  t.after(() => server.close());

  const { port } = server.address();
  const base = `http://127.0.0.1:${port}`;

  // 1. Unauthenticated blocked
  const unauth = await fetch(`${base}/api/resources`);
  assert.equal(unauth.status, 401);

  // 2. Login
  const login = await fetch(`${base}/api/auth/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ pin: '135790' }),
  }).then((r) => r.json());
  const headers = { 'X-PCControl-Token': login.token };

  // 3. Query top 4 by memory
  const resRam = await fetch(`${base}/api/resources?limit=4&sort=memory`, { headers });
  assert.equal(resRam.status, 200);
  const dataRam = await resRam.json();
  assert.equal(dataRam.ok, true);
  assert.equal(dataRam.sortBy, 'memory');
  assert.equal(dataRam.processes.length, 4);
  assert.ok(dataRam.processes[0].memoryMb >= dataRam.processes[1].memoryMb);
  assert.equal(dataRam.gpu.available, true);
  assert.ok(['ok', 'warn', 'critical'].includes(dataRam.alert.level));

  // 4. Query top 3 by CPU
  const resCpu = await fetch(`${base}/api/resources?limit=3&sort=cpu`, { headers });
  const dataCpu = await resCpu.json();
  assert.equal(dataCpu.sortBy, 'cpu');
  assert.equal(dataCpu.processes.length, 3);
  assert.ok(dataCpu.processes[0].cpuSeconds >= dataCpu.processes[1].cpuSeconds);

  // 5. Audit records resources_inspect
  const audit = await fetch(`${base}/api/audit`, { headers }).then((r) => r.json());
  assert.match(JSON.stringify(audit.entries), /resources_inspect/);
});
