import crypto from 'node:crypto';

const DEFAULT_TTL_MS = 12 * 60 * 60 * 1000; // 12 hours
const MAX_ATTEMPTS = 5;
const LOCKOUT_MS = 15 * 60 * 1000; // 15 minutes

export class AuthManager {
  constructor({ pin, secret, ttlMs = DEFAULT_TTL_MS } = {}) {
    if (!pin || typeof pin !== 'string' || pin.trim().length < 4) {
      throw new Error('PC_CONTROL_PIN must be at least 4 characters long.');
    }
    this.pin = pin.trim();
    this.secret = (secret && secret.trim().length >= 32)
      ? secret.trim()
      : crypto.randomBytes(32).toString('hex');
    this.ttlMs = ttlMs;
    this.attempts = new Map();
  }

  _getBucket(ip) {
    const key = ip || 'unknown';
    const now = Date.now();
    const record = this.attempts.get(key);
    if (!record || (record.lockedUntil && now > record.lockedUntil)) {
      const fresh = { count: 0, lockedUntil: 0 };
      this.attempts.set(key, fresh);
      return fresh;
    }
    return record;
  }

  isLockedOut(ip) {
    const record = this.attempts.get(ip || 'unknown');
    if (!record || !record.lockedUntil) return false;
    if (Date.now() > record.lockedUntil) {
      this.attempts.delete(ip || 'unknown');
      return false;
    }
    return true;
  }

  remainingLockoutSeconds(ip) {
    const record = this.attempts.get(ip || 'unknown');
    if (!record || !record.lockedUntil) return 0;
    return Math.max(0, Math.ceil((record.lockedUntil - Date.now()) / 1000));
  }

  verifyPin(candidate, ip) {
    if (this.isLockedOut(ip)) {
      return {
        ok: false,
        status: 429,
        error: 'Demasiados intentos fallidos. Espera antes de reintentar.',
        retryAfterSeconds: this.remainingLockoutSeconds(ip),
      };
    }

    const expectedBuf = crypto.createHash('sha256').update(this.pin).digest();
    const candidateBuf = crypto.createHash('sha256').update(String(candidate ?? '')).digest();
    const match = crypto.timingSafeEqual(expectedBuf, candidateBuf);

    if (!match) {
      const bucket = this._getBucket(ip);
      bucket.count += 1;
      if (bucket.count >= MAX_ATTEMPTS) {
        bucket.lockedUntil = Date.now() + LOCKOUT_MS;
        return {
          ok: false,
          status: 429,
          error: 'PIN bloqueado temporalmente por seguridad (15 min).',
          retryAfterSeconds: this.remainingLockoutSeconds(ip),
        };
      }
      return {
        ok: false,
        status: 401,
        error: `PIN incorrecto. Intentos restantes: ${MAX_ATTEMPTS - bucket.count}.`,
      };
    }

    this.attempts.delete(ip || 'unknown');
    const token = this.issueToken({ ip: ip || 'local' });
    return { ok: true, status: 200, token, expiresInSeconds: Math.floor(this.ttlMs / 1000) };
  }

  issueToken(claims = {}) {
    const payload = {
      sub: 'pc-control-owner',
      iat: Date.now(),
      exp: Date.now() + this.ttlMs,
      nonce: crypto.randomBytes(12).toString('hex'),
      ...claims,
    };
    const encoded = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
    const sig = crypto.createHmac('sha256', this.secret).update(encoded).digest('base64url');
    return `${encoded}.${sig}`;
  }

  verifyToken(token) {
    if (!token || typeof token !== 'string') return { valid: false, reason: 'missing' };
    const parts = token.split('.');
    if (parts.length !== 2) return { valid: false, reason: 'malformed' };

    const [encoded, providedSig] = parts;
    const expectedSig = crypto.createHmac('sha256', this.secret).update(encoded).digest('base64url');

    const a = Buffer.from(providedSig, 'utf8');
    const b = Buffer.from(expectedSig, 'utf8');
    if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
      return { valid: false, reason: 'signature' };
    }

    try {
      const payload = JSON.parse(Buffer.from(encoded, 'base64url').toString('utf8'));
      if (!payload.exp || Date.now() > payload.exp) {
        return { valid: false, reason: 'expired' };
      }
      return { valid: true, payload };
    } catch {
      return { valid: false, reason: 'corrupt' };
    }
  }
}
