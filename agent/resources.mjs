import os from 'node:os';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';

const execFileAsync = promisify(execFile);

export const DEFAULT_PROCESS_LIMIT = 8;
export const MAX_PROCESS_LIMIT = 20;

export function clampProcessLimit(raw) {
  const n = Number.parseInt(String(raw ?? DEFAULT_PROCESS_LIMIT), 10);
  if (!Number.isFinite(n) || n < 1) return DEFAULT_PROCESS_LIMIT;
  return Math.min(n, MAX_PROCESS_LIMIT);
}

export function normalizeSortBy(raw) {
  return String(raw || '').toLowerCase() === 'cpu' ? 'cpu' : 'memory';
}

/**
 * Evaluates RAM usage pressure and produces a clear tactical alert for the mobile PWA.
 */
export function evaluateMemoryAlert(memory, { warnPercent = 82, criticalPercent = 90 } = {}) {
  const pct = Number(memory?.usedPercent ?? 0);
  if (pct >= criticalPercent) {
    return {
      level: 'critical',
      thresholdPercent: criticalPercent,
      message: `ALERTA CRÍTICA DE RAM: ${pct}% en uso (${memory.freeGb} GB libres). Cierra procesos pesados.`,
    };
  }
  if (pct >= warnPercent) {
    return {
      level: 'warn',
      thresholdPercent: warnPercent,
      message: `Aviso de RAM alta: ${pct}% en uso (${memory.freeGb} GB libres).`,
    };
  }
  return {
    level: 'ok',
    thresholdPercent: warnPercent,
    message: `Memoria saludable: ${pct}% en uso (${memory.freeGb} GB libres).`,
  };
}

/**
 * Parses a single CSV line from:
 * nvidia-smi --query-gpu=name,utilization.gpu,memory.used,memory.total,temperature.gpu,power.draw --format=csv,noheader,nounits
 */
export function parseNvidiaSmiCsv(stdout) {
  const line = String(stdout || '')
    .split(/\r?\n/)
    .map((l) => l.trim())
    .find(Boolean);

  if (!line) {
    return { available: false, reason: 'empty_output' };
  }

  const parts = line.split(',').map((p) => p.trim());
  if (parts.length < 5) {
    return { available: false, reason: 'malformed_csv' };
  }

  const toNum = (val) => {
    const n = Number.parseFloat(String(val || '').replace(/[^0-9.\-]/g, ''));
    return Number.isFinite(n) ? n : null;
  };

  const name = parts[0] || 'NVIDIA GPU';
  const utilizationPercent = toNum(parts[1]) ?? 0;
  const vramUsedMb = toNum(parts[2]) ?? 0;
  const vramTotalMb = toNum(parts[3]) ?? 0;
  const temperatureC = toNum(parts[4]);
  const powerWatts = parts.length >= 6 ? toNum(parts[5]) : null;
  const vramUsedPercent =
    vramTotalMb > 0 ? Number(((vramUsedMb / vramTotalMb) * 100).toFixed(1)) : 0;

  return {
    available: true,
    name,
    utilizationPercent: Number(utilizationPercent.toFixed(1)),
    vramUsedMb: Math.round(vramUsedMb),
    vramTotalMb: Math.round(vramTotalMb),
    vramUsedPercent,
    temperatureC: temperatureC !== null ? Math.round(temperatureC) : null,
    powerWatts: powerWatts !== null ? Number(powerWatts.toFixed(1)) : null,
  };
}

/**
 * Normalizes and sorts PowerShell Get-Process JSON output safely.
 */
export function parseTopProcessesJson(rawJson, { limit = DEFAULT_PROCESS_LIMIT, sortBy = 'memory' } = {}) {
  const trimmed = String(rawJson || '').trim();
  if (!trimmed) return [];

  let parsed;
  try {
    parsed = JSON.parse(trimmed);
  } catch {
    return [];
  }

  const rows = Array.isArray(parsed) ? parsed : [parsed];
  const normalized = rows
    .filter((r) => r && typeof r === 'object')
    .map((r) => ({
      pid: Number(r.pid ?? r.Id ?? 0) || 0,
      name: String(r.name ?? r.ProcessName ?? 'unknown').slice(0, 64),
      memoryMb: Number((Number(r.memoryMb ?? 0) || 0).toFixed(1)),
      cpuSeconds: Number((Number(r.cpuSeconds ?? 0) || 0).toFixed(1)),
    }));

  const mode = normalizeSortBy(sortBy);
  normalized.sort((a, b) =>
    mode === 'cpu' ? b.cpuSeconds - a.cpuSeconds : b.memoryMb - a.memoryMb,
  );

  return normalized.slice(0, clampProcessLimit(limit));
}

async function queryLiveNvidiaGpu() {
  try {
    const { stdout } = await execFileAsync(
      'nvidia-smi',
      [
        '--query-gpu=name,utilization.gpu,memory.used,memory.total,temperature.gpu,power.draw',
        '--format=csv,noheader,nounits',
      ],
      { timeout: 4000, windowsHide: true },
    );
    return parseNvidiaSmiCsv(stdout);
  } catch {
    return { available: false, reason: 'nvidia_smi_unavailable' };
  }
}

async function queryLiveTopProcesses(limit, sortBy) {
  const safeLimit = clampProcessLimit(limit);
  const sortProp = normalizeSortBy(sortBy) === 'cpu' ? 'CPU' : 'WorkingSet64';
  const ps =
    `Get-Process -ErrorAction SilentlyContinue | ` +
    `Sort-Object -Property ${sortProp} -Descending | ` +
    `Select-Object -First ${safeLimit} ` +
    `@{n='pid';e={$_.Id}},` +
    `@{n='name';e={$_.ProcessName}},` +
    `@{n='memoryMb';e={[math]::Round($_.WorkingSet64/1MB,1)}},` +
    `@{n='cpuSeconds';e={if($null -ne $_.CPU){[math]::Round($_.CPU,1)}else{0}}} | ` +
    `ConvertTo-Json -Compress`;

  const { stdout } = await execFileAsync(
    'powershell.exe',
    ['-NoProfile', '-NonInteractive', '-Command', ps],
    { timeout: 6000, maxBuffer: 512 * 1024, windowsHide: true },
  );
  return parseTopProcessesJson(stdout, { limit: safeLimit, sortBy });
}

function getSystemMemorySnapshot() {
  const totalMem = os.totalmem();
  const freeMem = os.freemem();
  const usedMem = totalMem - freeMem;
  return {
    totalGb: Number((totalMem / 1024 ** 3).toFixed(2)),
    usedGb: Number((usedMem / 1024 ** 3).toFixed(2)),
    freeGb: Number((freeMem / 1024 ** 3).toFixed(2)),
    usedPercent: Number(((usedMem / totalMem) * 100).toFixed(1)),
  };
}

/**
 * Collects RAM pressure alert, NVIDIA GPU telemetry, and Top Processes safely.
 */
export async function collectResourcesSnapshot({
  dryRun = false,
  limit = DEFAULT_PROCESS_LIMIT,
  sortBy = 'memory',
} = {}) {
  const safeLimit = clampProcessLimit(limit);
  const safeSort = normalizeSortBy(sortBy);
  const memory = getSystemMemorySnapshot();
  const alert = evaluateMemoryAlert(memory);

  if (dryRun || process.platform !== 'win32') {
    const sampleProcesses = [
      { pid: 4104, name: 'chrome', memoryMb: 1420.5, cpuSeconds: 184.2 },
      { pid: 2208, name: 'Code', memoryMb: 980.2, cpuSeconds: 312.6 },
      { pid: 6180, name: 'ollama_llama_server', memoryMb: 860.0, cpuSeconds: 428.9 },
      { pid: 1840, name: 'node', memoryMb: 310.4, cpuSeconds: 95.1 },
      { pid: 3320, name: 'explorer', memoryMb: 192.0, cpuSeconds: 61.4 },
      { pid: 5012, name: 'msedge', memoryMb: 164.8, cpuSeconds: 44.0 },
    ];
    sampleProcesses.sort((a, b) =>
      safeSort === 'cpu' ? b.cpuSeconds - a.cpuSeconds : b.memoryMb - a.memoryMb,
    );

    return {
      ok: true,
      simulated: true,
      sortBy: safeSort,
      memory,
      alert,
      gpu: {
        available: true,
        name: 'NVIDIA GeForce RTX 3050 (Sim)',
        utilizationPercent: 24.0,
        vramUsedMb: 1480,
        vramTotalMb: 4096,
        vramUsedPercent: 36.1,
        temperatureC: 54,
        powerWatts: 28.4,
      },
      processes: sampleProcesses.slice(0, safeLimit),
      timestamp: new Date().toISOString(),
    };
  }

  const [gpu, processes] = await Promise.all([
    queryLiveNvidiaGpu(),
    queryLiveTopProcesses(safeLimit, safeSort),
  ]);

  return {
    ok: true,
    simulated: false,
    sortBy: safeSort,
    memory,
    alert,
    gpu,
    processes,
    timestamp: new Date().toISOString(),
  };
}
