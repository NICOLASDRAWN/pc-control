import { execFile } from 'node:child_process';
import { promisify } from 'node:util';

const execFileAsync = promisify(execFile);

/**
 * Normalizes panic mode options. `lockWorkstation` is always enforced true so
 * a panic trigger can never be downgraded into a no-lock state.
 */
export function normalizePanicOptions(raw = {}) {
  const obj = raw && typeof raw === 'object' ? raw : {};
  return {
    muteAudio: obj.muteAudio !== false,
    minimizeWindows: obj.minimizeWindows !== false,
    clearClipboard: obj.clearClipboard !== false,
    displayOff: Boolean(obj.displayOff),
    lockWorkstation: true,
  };
}

/**
 * Minimizes all open desktop windows via Windows Shell COM without closing apps.
 */
export async function minimizeAllWindows() {
  await execFileAsync(
    'powershell.exe',
    [
      '-NoProfile',
      '-NonInteractive',
      '-Command',
      '(New-Object -ComObject Shell.Application).MinimizeAll()',
    ],
    { timeout: 5000, windowsHide: true },
  );
}

/**
 * Runs the atomic privacy panic sequence with per-step fault isolation:
 * even if a non-critical step (e.g., minimize or mute) fails, `lock_workstation`
 * ALWAYS runs to secure the desktop immediately.
 */
export async function executePanicSequence({
  options = {},
  dryRun = false,
  handlers,
}) {
  const opts = normalizePanicOptions(options);
  const startedAt = Date.now();
  const steps = [];

  async function runStep(id, enabled, fn) {
    if (!enabled) {
      steps.push({ id, status: 'skipped', durationMs: 0 });
      return;
    }
    const t0 = Date.now();
    try {
      const detail = await fn();
      steps.push({
        id,
        status: 'ok',
        detail: typeof detail === 'string' ? detail : 'ok',
        durationMs: Date.now() - t0,
      });
    } catch (err) {
      steps.push({
        id,
        status: 'error',
        detail: err?.message || 'step_failed',
        durationMs: Date.now() - t0,
      });
    }
  }

  // 1. Mute audio
  await runStep('mute_audio', opts.muteAudio, () => handlers.muteAudio());

  // 2. Minimize all open windows
  await runStep('minimize_windows', opts.minimizeWindows, () => handlers.minimizeWindows());

  // 3. Optional privacy wipe of clipboard
  await runStep('clear_clipboard', opts.clearClipboard, () => handlers.clearClipboard());

  // 4. Mandatory Windows LockWorkStation (always runs even if earlier steps errored)
  await runStep('lock_workstation', true, () => handlers.lockWorkstation());

  // 5. Optional monitor power-off
  await runStep('display_off', opts.displayOff, () => handlers.displayOff());

  const lockStep = steps.find((s) => s.id === 'lock_workstation');
  const executed = steps.filter((s) => s.status !== 'skipped');
  const failedCount = executed.filter((s) => s.status === 'error').length;
  const durationMs = Date.now() - startedAt;
  const ok = lockStep?.status === 'ok';

  const labelMap = {
    mute_audio: 'audio silenciado',
    minimize_windows: 'ventanas minimizadas',
    clear_clipboard: 'portapapeles vacío',
    lock_workstation: 'Windows bloqueado',
    display_off: 'pantalla apagada',
  };
  const okLabels = steps.filter((s) => s.status === 'ok').map((s) => labelMap[s.id] || s.id);

  return {
    ok,
    partial: ok && failedCount > 0,
    simulated: Boolean(dryRun || process.platform !== 'win32'),
    durationMs,
    steps,
    message: ok
      ? `Modo Pánico ejecutado (${durationMs} ms): ${okLabels.join(' · ')}.`
      : 'Error crítico: no se pudo completar el bloqueo de Windows.',
  };
}
