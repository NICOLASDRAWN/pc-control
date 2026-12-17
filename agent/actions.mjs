import os from 'node:os';
import fs from 'node:fs';
import path from 'node:path';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import {
  clearWindowsClipboard,
  extractSafeUrl,
  readWindowsClipboard,
  validateClipboardText,
  writeWindowsClipboard,
} from './clipboard.mjs';
import { collectResourcesSnapshot } from './resources.mjs';
import { executePanicSequence, minimizeAllWindows } from './panic.mjs';
import { launchAllowedApp, listAllowedApps } from './launcher.mjs';

const execFileAsync = promisify(execFile);

const MEDIA_VK = Object.freeze({
  mute: 0xAD,
  vol_down: 0xAE,
  vol_up: 0xAF,
  play_pause: 0xB3,
  next: 0xB0,
  prev: 0xB1,
});

export class SystemActions {
  constructor({ dryRun = false, auditFile = null } = {}) {
    this.dryRun = Boolean(dryRun);
    this.auditFile = auditFile;
    this.recentAudit = [];
    this.simulatedClipboard = '';
    this.auditListeners = new Set();
  }

  onAudit(listener) {
    if (typeof listener === 'function') {
      this.auditListeners.add(listener);
      return () => this.auditListeners.delete(listener);
    }
    return () => {};
  }

  recordAudit(entry) {
    const record = {
      ts: new Date().toISOString(),
      ...entry,
    };
    this.recentAudit.unshift(record);
    if (this.recentAudit.length > 50) {
      this.recentAudit.length = 50;
    }
    if (this.auditFile) {
      try {
        fs.mkdirSync(path.dirname(this.auditFile), { recursive: true });
        fs.appendFileSync(this.auditFile, `${JSON.stringify(record)}\n`, 'utf8');
      } catch {
        // Non-fatal: keep in-memory audit available
      }
    }
    for (const listener of this.auditListeners) {
      try {
        listener(record);
      } catch {
        // Non-fatal listener failure
      }
    }
    return record;
  }

  getAuditLog(limit = 20) {
    return this.recentAudit.slice(0, Math.min(limit, 50));
  }

  getTelemetry() {
    const totalMem = os.totalmem();
    const freeMem = os.freemem();
    const usedMem = totalMem - freeMem;
    const cpus = os.cpus();

    return {
      hostname: os.hostname(),
      platform: os.platform(),
      release: os.release(),
      arch: os.arch(),
      uptimeSeconds: Math.floor(os.uptime()),
      cpuModel: cpus[0]?.model || 'Unknown CPU',
      cpuCores: cpus.length,
      memory: {
        totalGb: Number((totalMem / 1024 ** 3).toFixed(2)),
        usedGb: Number((usedMem / 1024 ** 3).toFixed(2)),
        freeGb: Number((freeMem / 1024 ** 3).toFixed(2)),
        usedPercent: Number(((usedMem / totalMem) * 100).toFixed(1)),
      },
      dryRun: this.dryRun,
      timestamp: new Date().toISOString(),
    };
  }

  async lockWorkstation(meta = {}) {
    if (this.dryRun || process.platform !== 'win32') {
      const note = this.dryRun ? 'dry-run simulated lock' : 'non-windows platform simulated lock';
      this.recordAudit({ action: 'lock', status: 'ok', detail: note, ...meta });
      return { ok: true, simulated: true, message: 'Bloqueo verificado (modo simulación).' };
    }

    await execFileAsync('rundll32.exe', ['user32.dll,LockWorkStation'], { timeout: 5000 });
    this.recordAudit({ action: 'lock', status: 'ok', detail: 'LockWorkStation invoked', ...meta });
    return { ok: true, simulated: false, message: 'Sesión de Windows bloqueada instantáneamente.' };
  }

  async displayOff(meta = {}) {
    if (this.dryRun || process.platform !== 'win32') {
      this.recordAudit({ action: 'display_off', status: 'ok', detail: 'simulated', ...meta });
      return { ok: true, simulated: true, message: 'Apagado de pantalla simulado.' };
    }

    const ps = `Add-Type -TypeDefinition 'using System; using System.Runtime.InteropServices; public class Pwr { [DllImport("user32.dll")] public static extern int SendMessage(int hWnd, int hMsg, int wParam, int lParam); }'; [Pwr]::SendMessage(-1, 0x0112, 0xF170, 2) | Out-Null`;
    await execFileAsync('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', ps], { timeout: 6000 });
    this.recordAudit({ action: 'display_off', status: 'ok', detail: 'SC_MONITORPOWER=2', ...meta });
    return { ok: true, simulated: false, message: 'Pantalla apagada en ahorro de energía.' };
  }

  async sendMediaKey(command, meta = {}) {
    const vk = MEDIA_VK[command];
    if (!vk) {
      return { ok: false, status: 400, error: `Comando multimedia no permitido: ${command}` };
    }

    if (this.dryRun || process.platform !== 'win32') {
      this.recordAudit({ action: `media:${command}`, status: 'ok', detail: 'simulated', ...meta });
      return { ok: true, simulated: true, command, message: `Tecla multimedia '${command}' simulada.` };
    }

    const ps = `Add-Type -TypeDefinition 'using System.Runtime.InteropServices; public class Kbd { [DllImport("user32.dll")] public static extern void keybd_event(byte bVk, byte bScan, uint dwFlags, int dwExtraInfo); }'; [Kbd]::keybd_event(${vk}, 0, 0, 0); [Kbd]::keybd_event(${vk}, 0, 2, 0)`;
    await execFileAsync('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', ps], { timeout: 5000 });
    this.recordAudit({ action: `media:${command}`, status: 'ok', detail: `vk=0x${vk.toString(16)}`, ...meta });
    return { ok: true, simulated: false, command, message: `Comando '${command}' ejecutado.` };
  }

  async listWindows(meta = {}) {
    if (this.dryRun || process.platform !== 'win32') {
      const sample = [
        { pid: 1001, process: 'Code', title: 'pc-control — Visual Studio Code' },
        { pid: 1002, process: 'chrome', title: 'GitHub — NICOLASDRAWN/pc-control' },
      ];
      this.recordAudit({ action: 'windows_list', status: 'ok', detail: 'simulated', ...meta });
      return { ok: true, simulated: true, windows: sample };
    }

    const ps = `Get-Process | Where-Object { $_.MainWindowHandle -ne 0 -and $_.MainWindowTitle } | Select-Object @{n='pid';e={$_.Id}},@{n='process';e={$_.ProcessName}},@{n='title';e={$_.MainWindowTitle}} | ConvertTo-Json -Compress`;
    const { stdout } = await execFileAsync('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', ps], { timeout: 6000 });
    const parsed = stdout.trim() ? JSON.parse(stdout) : [];
    const windows = Array.isArray(parsed) ? parsed : [parsed];
    this.recordAudit({ action: 'windows_list', status: 'ok', detail: `count=${windows.length}`, ...meta });
    return { ok: true, simulated: false, windows };
  }

  async readClipboard(meta = {}) {
    if (this.dryRun || process.platform !== 'win32') {
      const text = this.simulatedClipboard;
      const bytes = Buffer.byteLength(text, 'utf8');
      const url = extractSafeUrl(text);
      this.recordAudit({
        action: 'clipboard_read',
        status: 'ok',
        detail: `simulated bytes=${bytes}`,
        ...meta,
      });
      return {
        ok: true,
        simulated: true,
        text,
        bytes,
        truncated: false,
        url,
        updatedAt: new Date().toISOString(),
      };
    }

    const { text, bytes, truncated } = await readWindowsClipboard();
    const url = extractSafeUrl(text);
    // Never log clipboard content itself to protect passwords/PII
    this.recordAudit({
      action: 'clipboard_read',
      status: 'ok',
      detail: `bytes=${bytes}${truncated ? ' truncated' : ''}`,
      ...meta,
    });
    return {
      ok: true,
      simulated: false,
      text,
      bytes,
      truncated,
      url,
      updatedAt: new Date().toISOString(),
    };
  }

  async writeClipboard(rawText, meta = {}) {
    const check = validateClipboardText(rawText);
    if (!check.ok) {
      return { ok: false, status: check.status, error: check.error };
    }
    const url = extractSafeUrl(check.text);

    if (this.dryRun || process.platform !== 'win32') {
      this.simulatedClipboard = check.text;
      this.recordAudit({
        action: 'clipboard_write',
        status: 'ok',
        detail: `simulated bytes=${check.bytes}${url ? ' url' : ''}`,
        ...meta,
      });
      return {
        ok: true,
        simulated: true,
        bytes: check.bytes,
        url,
        message: `Texto enviado al portapapeles del PC (${check.bytes} B, simulación).`,
      };
    }

    await writeWindowsClipboard(check.text);
    this.recordAudit({
      action: 'clipboard_write',
      status: 'ok',
      detail: `bytes=${check.bytes}${url ? ' url' : ''}`,
      ...meta,
    });
    return {
      ok: true,
      simulated: false,
      bytes: check.bytes,
      url,
      message: `Texto copiado al portapapeles del PC (${check.bytes} B).`,
    };
  }

  async clearClipboard(meta = {}) {
    if (this.dryRun || process.platform !== 'win32') {
      this.simulatedClipboard = '';
      this.recordAudit({ action: 'clipboard_clear', status: 'ok', detail: 'simulated', ...meta });
      return { ok: true, simulated: true, message: 'Portapapeles del PC vaciado (simulación).' };
    }

    await clearWindowsClipboard();
    this.recordAudit({ action: 'clipboard_clear', status: 'ok', detail: 'cleared', ...meta });
    return { ok: true, simulated: false, message: 'Portapapeles del PC vaciado.' };
  }

  async getResources({ limit = 8, sortBy = 'memory', ...meta } = {}) {
    const snapshot = await collectResourcesSnapshot({
      dryRun: this.dryRun,
      limit,
      sortBy,
    });
    const gpuTag = snapshot.gpu.available ? `${snapshot.gpu.utilizationPercent}%` : 'none';
    this.recordAudit({
      action: 'resources_inspect',
      status: 'ok',
      detail: `top=${snapshot.processes.length} sort=${snapshot.sortBy} ram=${snapshot.memory.usedPercent}% gpu=${gpuTag}`,
      ...meta,
    });
    return snapshot;
  }

  async minimizeWindows(meta = {}) {
    if (this.dryRun || process.platform !== 'win32') {
      this.recordAudit({ action: 'minimize_windows', status: 'ok', detail: 'simulated', ...meta });
      return { ok: true, simulated: true, message: 'Ventanas minimizadas (simulación).' };
    }
    await minimizeAllWindows();
    this.recordAudit({ action: 'minimize_windows', status: 'ok', detail: 'Shell.MinimizeAll', ...meta });
    return { ok: true, simulated: false, message: 'Ventanas minimizadas.' };
  }

  async triggerPanicMode(options = {}, meta = {}) {
    const result = await executePanicSequence({
      options,
      dryRun: this.dryRun,
      handlers: {
        muteAudio: async () => {
          const r = await this.sendMediaKey('mute', { ...meta, source: 'panic' });
          if (!r.ok) throw new Error(r.error || 'mute_failed');
          return r.message;
        },
        minimizeWindows: async () => {
          const r = await this.minimizeWindows({ ...meta, source: 'panic' });
          return r.message;
        },
        clearClipboard: async () => {
          const r = await this.clearClipboard({ ...meta, source: 'panic' });
          return r.message;
        },
        lockWorkstation: async () => {
          const r = await this.lockWorkstation({ ...meta, source: 'panic' });
          return r.message;
        },
        displayOff: async () => {
          const r = await this.displayOff({ ...meta, source: 'panic' });
          return r.message;
        },
      },
    });

    const executedIds = result.steps.filter((s) => s.status === 'ok').map((s) => s.id).join(',');
    this.recordAudit({
      action: 'panic_privacy',
      status: result.ok ? (result.partial ? 'partial' : 'ok') : 'error',
      detail: `ok=[${executedIds}] duration=${result.durationMs}ms`,
      ...meta,
    });
    return result;
  }

  getLauncherCatalog() {
    return listAllowedApps({ dryRun: this.dryRun });
  }

  launchApp(appId, meta = {}) {
    const result = launchAllowedApp(appId, { dryRun: this.dryRun });
    const safeTag = typeof appId === 'string' ? appId.replace(/[^a-z0-9_-]/gi, '').slice(0, 24) : 'invalid';
    this.recordAudit({
      action: `launcher:${safeTag || 'invalid'}`,
      status: result.ok ? 'ok' : 'denied',
      detail: result.ok ? (result.simulated ? 'simulated' : 'launched') : result.error,
      ...meta,
    });
    return result;
  }
}
