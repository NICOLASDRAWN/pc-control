import fs from 'node:fs';
import path from 'node:path';
import { spawn } from 'node:child_process';

/**
 * Strictly hardcoded Windows application allowlist.
 * Zero user-supplied paths, zero CLI arguments, zero shell interpolation.
 */
export const APP_ALLOWLIST = Object.freeze({
  chrome: Object.freeze({
    id: 'chrome',
    label: 'Google Chrome',
    category: 'WEB',
    candidates: (env) => [
      path.join(env.ProgramFiles || 'C:\\Program Files', 'Google', 'Chrome', 'Application', 'chrome.exe'),
      path.join(env['ProgramFiles(x86)'] || 'C:\\Program Files (x86)', 'Google', 'Chrome', 'Application', 'chrome.exe'),
      path.join(env.LOCALAPPDATA || '', 'Google', 'Chrome', 'Application', 'chrome.exe'),
    ],
  }),
  edge: Object.freeze({
    id: 'edge',
    label: 'Microsoft Edge',
    category: 'WEB',
    candidates: (env) => [
      path.join(env['ProgramFiles(x86)'] || 'C:\\Program Files (x86)', 'Microsoft', 'Edge', 'Application', 'msedge.exe'),
      path.join(env.ProgramFiles || 'C:\\Program Files', 'Microsoft', 'Edge', 'Application', 'msedge.exe'),
    ],
  }),
  vscode: Object.freeze({
    id: 'vscode',
    label: 'VS Code',
    category: 'DEV',
    candidates: (env) => [
      path.join(env.LOCALAPPDATA || '', 'Programs', 'Microsoft VS Code', 'Code.exe'),
      path.join(env.ProgramFiles || 'C:\\Program Files', 'Microsoft VS Code', 'Code.exe'),
    ],
  }),
  spotify: Object.freeze({
    id: 'spotify',
    label: 'Spotify',
    category: 'MEDIA',
    candidates: (env) => [
      path.join(env.APPDATA || '', 'Spotify', 'Spotify.exe'),
      path.join(env.LOCALAPPDATA || '', 'Microsoft', 'WindowsApps', 'Spotify.exe'),
    ],
  }),
  explorer: Object.freeze({
    id: 'explorer',
    label: 'Explorador',
    category: 'SISTEMA',
    candidates: (env) => [
      path.join(env.SystemRoot || 'C:\\Windows', 'explorer.exe'),
    ],
  }),
  terminal: Object.freeze({
    id: 'terminal',
    label: 'Windows Terminal',
    category: 'DEV',
    candidates: (env) => [
      path.join(env.LOCALAPPDATA || '', 'Microsoft', 'WindowsApps', 'wt.exe'),
    ],
  }),
  notepad: Object.freeze({
    id: 'notepad',
    label: 'Bloc de Notas',
    category: 'UTIL',
    candidates: (env) => [
      path.join(env.SystemRoot || 'C:\\Windows', 'system32', 'notepad.exe'),
    ],
  }),
  calc: Object.freeze({
    id: 'calc',
    label: 'Calculadora',
    category: 'UTIL',
    candidates: (env) => [
      path.join(env.SystemRoot || 'C:\\Windows', 'system32', 'calc.exe'),
    ],
  }),
});

export function isAllowedAppId(appId) {
  return typeof appId === 'string' && Object.prototype.hasOwnProperty.call(APP_ALLOWLIST, appId);
}

export function resolveAllowedBinary(appId, { env = process.env, existsSync = fs.existsSync } = {}) {
  if (!isAllowedAppId(appId)) return null;
  const spec = APP_ALLOWLIST[appId];
  for (const candidate of spec.candidates(env)) {
    if (candidate && existsSync(candidate)) {
      return candidate;
    }
  }
  return null;
}

/**
 * Returns the public allowlist catalog without leaking host filesystem paths.
 */
export function listAllowedApps({
  dryRun = false,
  env = process.env,
  existsSync = fs.existsSync,
} = {}) {
  return Object.keys(APP_ALLOWLIST).map((id) => {
    const spec = APP_ALLOWLIST[id];
    const available = dryRun || process.platform !== 'win32'
      ? true
      : Boolean(resolveAllowedBinary(id, { env, existsSync }));
    return {
      id: spec.id,
      label: spec.label,
      category: spec.category,
      available,
    };
  });
}

/**
 * Launches a strictly allowlisted application detached without invoking any shell.
 */
export function launchAllowedApp(
  appId,
  {
    dryRun = false,
    env = process.env,
    existsSync = fs.existsSync,
    spawnFn = spawn,
    platform = process.platform,
  } = {},
) {
  if (!isAllowedAppId(appId)) {
    return {
      ok: false,
      status: 400,
      error: 'Aplicación no permitida por la lista blanca de seguridad.',
    };
  }

  const spec = APP_ALLOWLIST[appId];
  if (dryRun || platform !== 'win32') {
    return {
      ok: true,
      status: 200,
      simulated: true,
      appId: spec.id,
      label: spec.label,
      message: `${spec.label} iniciada (modo simulación).`,
    };
  }

  const binaryPath = resolveAllowedBinary(appId, { env, existsSync });
  if (!binaryPath) {
    return {
      ok: false,
      status: 404,
      error: `${spec.label} no está instalada en las rutas estándar de este equipo.`,
    };
  }

  const child = spawnFn(binaryPath, [], {
    detached: true,
    stdio: 'ignore',
    shell: false,
    windowsHide: false,
  });
  if (child && typeof child.unref === 'function') {
    child.unref();
  }

  return {
    ok: true,
    status: 200,
    simulated: false,
    appId: spec.id,
    label: spec.label,
    message: `${spec.label} abierta en el computador.`,
  };
}
