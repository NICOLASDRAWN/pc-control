export const DEFAULT_STREAM_INTERVAL_MS = 3000;
export const MIN_STREAM_INTERVAL_MS = 1000;
export const MAX_STREAM_INTERVAL_MS = 30000;
export const DEFAULT_MAX_SSE_CLIENTS = 8;

export function clampStreamInterval(raw, { min = MIN_STREAM_INTERVAL_MS, max = MAX_STREAM_INTERVAL_MS } = {}) {
  const n = Number.parseInt(String(raw ?? DEFAULT_STREAM_INTERVAL_MS), 10);
  if (!Number.isFinite(n)) return DEFAULT_STREAM_INTERVAL_MS;
  return Math.max(min, Math.min(max, n));
}

/**
 * Formats a standards-compliant Server-Sent Events (SSE) frame while stripping
 * CR/LF from event names and IDs to prevent header/frame injection.
 */
export function formatSseEvent(event, data, id = null) {
  const safeEvent = String(event || 'message').replace(/[\r\n]+/g, '').slice(0, 64);
  const lines = [];
  if (id !== null && id !== undefined) {
    const safeId = String(id).replace(/[\r\n]+/g, '').slice(0, 64);
    lines.push(`id: ${safeId}`);
  }
  lines.push(`event: ${safeEvent}`);
  const payload = typeof data === 'string' ? data : JSON.stringify(data);
  for (const part of payload.split(/\r?\n/)) {
    lines.push(`data: ${part}`);
  }
  return `${lines.join('\n')}\n\n`;
}

/**
 * Lightweight, bounded SSE hub for continuous telemetry and instant audit push.
 */
export class TelemetryStreamHub {
  constructor({
    maxClients = DEFAULT_MAX_SSE_CLIENTS,
    defaultIntervalMs = DEFAULT_STREAM_INTERVAL_MS,
    minIntervalMs = MIN_STREAM_INTERVAL_MS,
    getSnapshot,
  } = {}) {
    this.maxClients = Math.max(1, Number(maxClients) || DEFAULT_MAX_SSE_CLIENTS);
    this.defaultIntervalMs = Number(defaultIntervalMs) || DEFAULT_STREAM_INTERVAL_MS;
    this.minIntervalMs = Math.max(50, Number(minIntervalMs) || MIN_STREAM_INTERVAL_MS);
    this.getSnapshot = getSnapshot;
    this.clients = new Set();
    this.seq = 0;
  }

  get clientCount() {
    return this.clients.size;
  }

  attach(req, res, { intervalMs } = {}) {
    if (this.clients.size >= this.maxClients) {
      return { ok: false, status: 429, error: 'Límite de conexiones SSE simultáneas alcanzado.' };
    }

    const tickMs = clampStreamInterval(intervalMs ?? this.defaultIntervalMs, {
      min: this.minIntervalMs,
      max: MAX_STREAM_INTERVAL_MS,
    });

    res.writeHead(200, {
      'Content-Type': 'text/event-stream; charset=utf-8',
      'Cache-Control': 'no-store, no-transform',
      Connection: 'keep-alive',
      'X-Accel-Buffering': 'no',
      'X-Content-Type-Options': 'nosniff',
      'X-Frame-Options': 'DENY',
      'Referrer-Policy': 'no-referrer',
    });

    const client = { res, timer: null };
    this.clients.add(client);

    const writeSafe = (chunk) => {
      if (res.writableEnded || res.destroyed) {
        cleanup();
        return false;
      }
      try {
        res.write(chunk);
        return true;
      } catch {
        cleanup();
        return false;
      }
    };

    const cleanup = () => {
      if (client.timer) {
        clearInterval(client.timer);
        client.timer = null;
      }
      this.clients.delete(client);
    };

    req.on('close', cleanup);
    req.on('error', cleanup);
    res.on('close', cleanup);

    // Send immediate initial hydration snapshot
    const initial = this.getSnapshot ? this.getSnapshot(this.clients.size) : {};
    writeSafe(formatSseEvent('snapshot', initial, ++this.seq));

    // Periodic live telemetry tick (unref so graceful exit never hangs)
    client.timer = setInterval(() => {
      const snap = this.getSnapshot ? this.getSnapshot(this.clients.size) : {};
      writeSafe(
        formatSseEvent(
          'telemetry',
          {
            telemetry: snap.telemetry,
            alert: snap.alert,
            connectedClients: this.clients.size,
            ts: new Date().toISOString(),
          },
          ++this.seq,
        ),
      );
    }, tickMs);
    if (typeof client.timer.unref === 'function') {
      client.timer.unref();
    }

    return { ok: true, client };
  }

  broadcast(event, data) {
    if (this.clients.size === 0) return 0;
    const frame = formatSseEvent(event, data, ++this.seq);
    let delivered = 0;
    for (const client of [...this.clients]) {
      if (client.res.writableEnded || client.res.destroyed) {
        if (client.timer) clearInterval(client.timer);
        this.clients.delete(client);
        continue;
      }
      try {
        client.res.write(frame);
        delivered++;
      } catch {
        if (client.timer) clearInterval(client.timer);
        this.clients.delete(client);
      }
    }
    return delivered;
  }

  broadcastAudit(entry) {
    return this.broadcast('audit', { entry, connectedClients: this.clients.size });
  }

  closeAll() {
    for (const client of [...this.clients]) {
      if (client.timer) {
        clearInterval(client.timer);
        client.timer = null;
      }
      try {
        if (!client.res.writableEnded) client.res.end();
      } catch {
        // Ignore already-closed sockets
      }
      this.clients.delete(client);
    }
  }
}
