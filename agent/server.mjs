import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { AuthManager } from './auth.mjs';
import { SystemActions } from './actions.mjs';
import { buildPairingInfo, encodeQrMatrix, formatPairingBanner, renderQrSvg } from './pairing.mjs';
import { evaluateMemoryAlert } from './resources.mjs';
import { TelemetryStreamHub } from './stream.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT_DIR = path.resolve(__dirname, '..');
const WEB_DIR = path.join(ROOT_DIR, 'web');

const MIME_TYPES = Object.freeze({
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.webmanifest': 'application/manifest+json; charset=utf-8',
  '.svg': 'image/svg+xml',
});

export function loadEnvFile(envPath = path.join(ROOT_DIR, '.env')) {
  if (!fs.existsSync(envPath)) return {};
  const loaded = {};
  const lines = fs.readFileSync(envPath, 'utf8').split(/\r?\n/);
  for (const raw of lines) {
    const line = raw.trim();
    if (!line || line.startsWith('#')) continue;
    const eq = line.indexOf('=');
    if (eq === -1) continue;
    const key = line.slice(0, eq).trim();
    const val = line.slice(eq + 1).trim().replace(/^["']|["']$/g, '');
    if (!(key in process.env)) {
      process.env[key] = val;
    }
    loaded[key] = val;
  }
  return loaded;
}

function readJsonBody(req, maxBytes = 16 * 1024) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > maxBytes) {
        reject(new Error('PAYLOAD_TOO_LARGE'));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (chunks.length === 0) return resolve({});
      try {
        resolve(JSON.parse(Buffer.concat(chunks).toString('utf8')));
      } catch {
        reject(new Error('INVALID_JSON'));
      }
    });
    req.on('error', reject);
  });
}

function sendJson(res, status, data, extraHeaders = {}) {
  const payload = JSON.stringify(data);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
    'Referrer-Policy': 'no-referrer',
    ...extraHeaders,
  });
  res.end(payload);
}

const STATIC_CSP =
  "default-src 'self'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'";

function serveStatic(reqPath, res) {
  const safePath = reqPath === '/' ? '/index.html' : reqPath;
  const resolved = path.resolve(WEB_DIR, `.${safePath}`);
  if (!resolved.startsWith(WEB_DIR) || !fs.existsSync(resolved) || fs.statSync(resolved).isDirectory()) {
    return false;
  }
  const ext = path.extname(resolved);
  const headers = {
    'Content-Type': MIME_TYPES[ext] || 'application/octet-stream',
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
    'Referrer-Policy': 'no-referrer',
  };
  if (ext === '.html') {
    headers['Content-Security-Policy'] = STATIC_CSP;
  }
  res.writeHead(200, headers);
  fs.createReadStream(resolved).pipe(res);
  return true;
}

function extractTokenHeader(req) {
  const raw = req.headers['x-pccontrol-token'];
  if (typeof raw !== 'string') return '';
  return raw;
}

export function createPcControlServer(options = {}) {
  const pin = options.pin || process.env.PC_CONTROL_PIN || '000000';
  const secret = options.secret || process.env.PC_CONTROL_SECRET || '';
  const dryRun = options.dryRun ?? (process.env.PC_CONTROL_DRY_RUN === '1');
  const auditFile = options.auditFile ?? path.join(ROOT_DIR, 'logs', 'audit.jsonl');

  const auth = new AuthManager({
    pin,
    secret,
    ttlMs: options.ttlMs,
    nowFn: options.nowFn,
  });
  const actions = new SystemActions({ dryRun, auditFile });
  const streamHub = new TelemetryStreamHub({
    maxClients: options.maxStreamClients,
    defaultIntervalMs: options.streamIntervalMs,
    minIntervalMs: options.minStreamIntervalMs,
    getSnapshot: (connectedClients) => {
      const telemetry = actions.getTelemetry();
      return {
        telemetry,
        alert: evaluateMemoryAlert(telemetry.memory),
        audit: actions.getAuditLog(15),
        connectedClients,
        ts: new Date().toISOString(),
      };
    },
  });
  actions.onAudit((entry) => streamHub.broadcastAudit(entry));

  const server = http.createServer(async (req, res) => {
    const url = new URL(req.url || '/', 'http://localhost');
    const clientIp = req.socket.remoteAddress || 'unknown';

    if (req.method === 'GET' && url.pathname === '/api/health') {
      return sendJson(res, 200, {
        status: 'ok',
        service: 'pc-control-agent',
        version: '0.8.0',
        dryRun,
        timestamp: new Date().toISOString(),
      });
    }

    if (req.method === 'POST' && url.pathname === '/api/auth/login') {
      try {
        const body = await readJsonBody(req);
        const result = auth.verifyPin(body.pin, clientIp);
        actions.recordAudit({
          action: 'auth_login',
          status: result.ok ? 'ok' : 'denied',
          ip: clientIp,
        });
        const headers = result.retryAfterSeconds ? { 'Retry-After': String(result.retryAfterSeconds) } : {};
        return sendJson(res, result.status, result, headers);
      } catch (err) {
        const code = err.message === 'PAYLOAD_TOO_LARGE' ? 413 : 400;
        return sendJson(res, code, { ok: false, error: 'Solicitud JSON inválida.' });
      }
    }

    if (url.pathname.startsWith('/api/')) {
      const token = extractTokenHeader(req);
      const verification = auth.verifyToken(token);
      if (!verification.valid) {
        return sendJson(res, 401, {
          ok: false,
          error: 'No autorizado. Inicia sesión con tu PIN.',
          reason: verification.reason,
        });
      }

      try {
        if (req.method === 'POST' && url.pathname === '/api/auth/logout') {
          const revoked = auth.revokeToken(token);
          actions.recordAudit({ action: 'auth_logout', status: revoked.ok ? 'ok' : 'denied', ip: clientIp });
          return sendJson(res, 200, { ok: true, message: 'Sesión revocada en el servidor.' });
        }

        if (req.method === 'POST' && url.pathname === '/api/auth/rotate') {
          const rotated = auth.rotateToken(token, { ip: clientIp });
          actions.recordAudit({ action: 'auth_rotate', status: rotated.ok ? 'ok' : 'denied', ip: clientIp });
          return sendJson(res, rotated.status, rotated);
        }

        if (req.method === 'GET' && url.pathname === '/api/telemetry') {
          return sendJson(res, 200, { ok: true, telemetry: actions.getTelemetry() });
        }

        if (req.method === 'GET' && url.pathname === '/api/stream') {
          const intervalParam = url.searchParams.get('interval');
          const attached = streamHub.attach(req, res, {
            intervalMs: intervalParam ? Number(intervalParam) : undefined,
          });
          if (!attached.ok) {
            return sendJson(res, attached.status, { ok: false, error: attached.error });
          }
          return;
        }

        if (req.method === 'GET' && url.pathname === '/api/resources') {
          const limit = url.searchParams.get('limit');
          const sortBy = url.searchParams.get('sort') || 'memory';
          const result = await actions.getResources({ limit, sortBy, ip: clientIp });
          return sendJson(res, 200, result);
        }

        if (req.method === 'GET' && url.pathname === '/api/audit') {
          return sendJson(res, 200, { ok: true, entries: actions.getAuditLog(20) });
        }

        if (req.method === 'GET' && url.pathname === '/api/pairing') {
          const info = buildPairingInfo({
            host: options.host || process.env.PC_CONTROL_HOST || 'auto',
            port: options.port || process.env.PC_CONTROL_PORT || 4789,
          });
          const qrSvg = renderQrSvg(encodeQrMatrix(info.url));
          return sendJson(res, 200, { ok: true, pairing: info, qrSvg });
        }

        if (req.method === 'GET' && url.pathname === '/api/actions/windows') {
          const result = await actions.listWindows({ ip: clientIp });
          return sendJson(res, 200, result);
        }

        if (req.method === 'POST' && url.pathname === '/api/actions/lock') {
          const result = await actions.lockWorkstation({ ip: clientIp });
          return sendJson(res, 200, result);
        }

        if (req.method === 'POST' && url.pathname === '/api/actions/panic') {
          let body = {};
          try {
            body = await readJsonBody(req);
          } catch {
            return sendJson(res, 400, { ok: false, error: 'Solicitud JSON inválida para Modo Pánico.' });
          }
          const result = await actions.triggerPanicMode(body, { ip: clientIp });
          return sendJson(res, result.ok ? 200 : 500, result);
        }

        if (req.method === 'POST' && url.pathname === '/api/actions/display-off') {
          const result = await actions.displayOff({ ip: clientIp });
          return sendJson(res, 200, result);
        }

        if (req.method === 'POST' && url.pathname === '/api/actions/media') {
          const body = await readJsonBody(req);
          const result = await actions.sendMediaKey(body.command, { ip: clientIp });
          return sendJson(res, result.ok ? 200 : (result.status || 400), result);
        }

        if (req.method === 'GET' && url.pathname === '/api/clipboard') {
          const result = await actions.readClipboard({ ip: clientIp });
          return sendJson(res, 200, result);
        }

        if (req.method === 'POST' && url.pathname === '/api/clipboard') {
          try {
            const body = await readJsonBody(req, 32 * 1024);
            const result = await actions.writeClipboard(body.text, { ip: clientIp });
            return sendJson(res, result.ok ? 200 : (result.status || 400), result);
          } catch (err) {
            const code = err.message === 'PAYLOAD_TOO_LARGE' ? 413 : 400;
            return sendJson(res, code, { ok: false, error: 'Payload de portapapeles inválido o demasiado grande.' });
          }
        }

        if (req.method === 'DELETE' && url.pathname === '/api/clipboard') {
          const result = await actions.clearClipboard({ ip: clientIp });
          return sendJson(res, 200, result);
        }

        if (req.method === 'GET' && url.pathname === '/api/launcher') {
          return sendJson(res, 200, { ok: true, apps: actions.getLauncherCatalog() });
        }

        if (req.method === 'POST' && url.pathname === '/api/launcher') {
          let body = {};
          try {
            body = await readJsonBody(req, 4 * 1024);
          } catch {
            return sendJson(res, 400, { ok: false, error: 'Solicitud JSON inválida.' });
          }
          const result = actions.launchApp(body.appId, { ip: clientIp });
          return sendJson(res, result.status || (result.ok ? 200 : 400), result);
        }

        return sendJson(res, 404, { ok: false, error: 'Endpoint no encontrado.' });
      } catch (err) {
        actions.recordAudit({ action: url.pathname, status: 'error', ip: clientIp, detail: err.message });
        return sendJson(res, 500, { ok: false, error: 'Error ejecutando la acción en el equipo.' });
      }
    }

    if (req.method === 'GET' && serveStatic(url.pathname, res)) {
      return;
    }

    sendJson(res, 404, { ok: false, error: 'Recurso no encontrado.' });
  });

  server.on('close', () => streamHub.closeAll());

  return { server, auth, actions, streamHub };
}

const isDirectRun = process.argv[1] && path.resolve(process.argv[1]) === __filename;
if (isDirectRun) {
  loadEnvFile();
  const configuredHost = process.env.PC_CONTROL_HOST || 'auto';
  const port = Number(process.env.PC_CONTROL_PORT || 4789);
  const pairing = buildPairingInfo({ host: configuredHost, port });
  const bindHost = configuredHost === 'auto' ? pairing.host : configuredHost;
  const { server } = createPcControlServer({ host: bindHost, port });
  server.listen(port, bindHost, () => {
    console.log(`[PC-CONTROL] Agente activo en http://${bindHost}:${port} (${pairing.mode})`);
    console.log(`[PC-CONTROL] Modo simulación: ${process.env.PC_CONTROL_DRY_RUN === '1' ? 'ON' : 'OFF'}`);
    if (process.env.PC_CONTROL_NO_QR !== '1') {
      console.log(formatPairingBanner({ host: bindHost, port }).banner);
    }
  });
}
