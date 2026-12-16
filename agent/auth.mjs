import crypto from 'node:crypto';

const DEFAULT_TTL_MS = 12 * 60 * 60 * 1000; // 12 hours
const MAX_ATTEMPTS = 5;
const LOCKOUT_MS = 15 * 60 * 1000; // 15 minutes
const MAX_TOKEN_LENGTH = 1024;
const MAX_PIN_LENGTH = 64;
const MAX_CLOCK_SKEW_MS = 60 * 1000; // 60s tolerance for iat
const MAX_IP_BUCKETS = 2000;
const MAX_REVOKED_ENTRIES = 5000;
const BASE64URL_RE = /^[A-Za-z0-9_-]+$/;
const EXPECTED_SUB = 'pc-control-owner';

export class AuthManager {
  constructor({ pin, secret, ttlMs = DEFAULT_TTL_MS, nowFn = () => Date.now() } = {}) {
    if (!pin || typeof pin !== 'string' || pin.trim().length < 4) {
      throw new Error('PC_CONTROL_PIN must be at least 4 characters long.');
    }
    this.pin = pin.trim();
    this.secret = (secret && secret.trim().length >= 32)
      ? secret.trim()
      : crypto.randomBytes(32).toString('hex');
    this.ttlMs = Number.isFinite(ttlMs) && ttlMs > 0 ? ttlMs : DEFAULT_TTL_MS;
    this.nowFn = typeof nowFn === 'function' ? nowFn : () => Date.now();
    this.attempts = new Map();
    this.revokedJtis = new Map(); // jti -> expMs
  }

  _now() {
    return this.nowFn();
  }

  _pruneAttempts() {
    if (this.attempts.size <= MAX_IP_BUCKETS) return;
    const now = this._now();
    for (const [key, rec] of this.attempts.entries()) {
      if (rec.lockedUntil && now > rec.lockedUntil) {
        this.attempts.delete(key);
      }
    }
    while (this.attempts.size > MAX_IP_BUCKETS) {
      const oldest = this.attempts.keys().next().value;
      if (oldest === undefined) break;
      this.attempts.delete(oldest);
    }
  }

  _pruneRevoked() {
    const now = this._now();
    for (const [jti, exp] of this.revokedJtis.entries()) {
      if (now > exp) {
        this.revokedJtis.delete(jti);
      }
    }
    while (this.revokedJtis.size > MAX_REVOKED_ENTRIES) {
      const oldest = this.revokedJtis.keys().next().value;
      if (oldest === undefined) break;
      this.revokedJtis.delete(oldest);
    }
  }

  _getBucket(ip) {
    const key = typeof ip === 'string' && ip.trim() ? ip.trim().slice(0, 64) : 'unknown';
    const now = this._now();
    const record = this.attempts.get(key);
    if (!record || (record.lockedUntil && now > record.lockedUntil)) {
      const fresh = { count: 0, lockedUntil: 0 };
      this.attempts.set(key, fresh);
      this._pruneAttempts();
      return fresh;
    }
    return record;
  }

  isLockedOut(ip) {
    const key = typeof ip === 'string' && ip.trim() ? ip.trim().slice(0, 64) : 'unknown';
    const record = this.attempts.get(key);
    if (!record || !record.lockedUntil) return false;
    if (this._now() > record.lockedUntil) {
      this.attempts.delete(key);
      return false;
    }
    return true;
  }

  remainingLockoutSeconds(ip) {
    const key = typeof ip === 'string' && ip.trim() ? ip.trim().slice(0, 64) : 'unknown';
    const record = this.attempts.get(key);
    if (!record || !record.lockedUntil) return 0;
    return Math.max(0, Math.ceil((record.lockedUntil - this._now()) / 1000));
  }

  _recordFailure(ip) {
    const bucket = this._getBucket(ip);
    bucket.count += 1;
    if (bucket.count >= MAX_ATTEMPTS) {
      bucket.lockedUntil = this._now() + LOCKOUT_MS;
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

  verifyPin(candidate, ip) {
    if (this.isLockedOut(ip)) {
      return {
        ok: false,
        status: 429,
        error: 'Demasiados intentos fallidos. Espera antes de reintentar.',
        retryAfterSeconds: this.remainingLockoutSeconds(ip),
      };
    }

    if (typeof candidate !== 'string' || candidate.length === 0 || candidate.length > MAX_PIN_LENGTH) {
      return this._recordFailure(ip);
    }

    const expectedBuf = crypto.createHash('sha256').update(this.pin).digest();
    const candidateBuf = crypto.createHash('sha256').update(candidate).digest();
    const match = crypto.timingSafeEqual(expectedBuf, candidateBuf);

    if (!match) {
      return this._recordFailure(ip);
    }

    const key = typeof ip === 'string' && ip.trim() ? ip.trim().slice(0, 64) : 'unknown';
    this.attempts.delete(key);
    const token = this.issueToken({ ip: ip || 'local' });
    return { ok: true, status: 200, token, expiresInSeconds: Math.floor(this.ttlMs / 1000) };
  }

  issueToken(claims = {}) {
    const now = this._now();
    const safeClaims = claims && typeof claims === 'object' && !Array.isArray(claims) ? claims : {};
    const payload = {
      ...safeClaims,
      sub: EXPECTED_SUB,
      jti: crypto.randomBytes(16).toString('hex'),
      iat: now,
      exp: now + this.ttlMs,
      nonce: crypto.randomBytes(12).toString('hex'),
    };
    const encoded = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
    const sig = crypto.createHmac('sha256', this.secret).update(encoded).digest('base64url');
    return `${encoded}.${sig}`;
  }

  verifyToken(token) {
    if (!token || typeof token !== 'string') return { valid: false, reason: 'missing' };
    if (token.length > MAX_TOKEN_LENGTH) return { valid: false, reason: 'oversized' };
    if (/[\s\r\n\0]/.test(token)) return { valid: false, reason: 'malformed' };

    const parts = token.split('.');
    if (parts.length !== 2) return { valid: false, reason: 'malformed' };

    const [encoded, providedSig] = parts;
    if (!encoded || !providedSig || !BASE64URL_RE.test(encoded) || !BASE64URL_RE.test(providedSig)) {
      return { valid: false, reason: 'malformed' };
    }

    const expectedSig = crypto.createHmac('sha256', this.secret).update(encoded).digest('base64url');

    const a = Buffer.from(providedSig, 'utf8');
    const b = Buffer.from(expectedSig, 'utf8');
    if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
      return { valid: false, reason: 'signature' };
    }

    try {
      const payload = JSON.parse(Buffer.from(encoded, 'base64url').toString('utf8'));
      if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
        return { valid: false, reason: 'corrupt' };
      }
      if (payload.sub !== EXPECTED_SUB) {
        return { valid: false, reason: 'invalid_sub' };
      }
      if (typeof payload.jti !== 'string' || payload.jti.length < 16) {
        return { valid: false, reason: 'missing_jti' };
      }
      if (typeof payload.exp !== 'number' || !Number.isFinite(payload.exp)) {
        return { valid: false, reason: 'corrupt' };
      }
      if (typeof payload.iat !== 'number' || !Number.isFinite(payload.iat)) {
        return { valid: false, reason: 'corrupt' };
      }

      const now = this._now();
      if (payload.iat > now + MAX_CLOCK_SKEW_MS) {
        return { valid: false, reason: 'future_iat' };
      }
      if (now > payload.exp) {
        return { valid: false, reason: 'expired' };
      }

      this._pruneRevoked();
      if (this.revokedJtis.has(payload.jti)) {
        return { valid: false, reason: 'revoked' };
      }

      return { valid: true, payload };
    } catch {
      return { valid: false, reason: 'corrupt' };
    }
  }

  revokeToken(token) {
    const check = this.verifyToken(token);
    if (!check.valid) {
      return { ok: false, reason: check.reason };
    }
    this._pruneRevoked();
    this.revokedJtis.set(check.payload.jti, check.payload.exp);
    return { ok: true, jti: check.payload.jti };
  }

  rotateToken(token, claims = {}) {
    const check = this.verifyToken(token);
    if (!check.valid) {
      return { ok: false, status: 401, reason: check.reason, error: 'Token inválido o revocado.' };
    }
    this._pruneRevoked();
    this.revokedJtis.set(check.payload.jti, check.payload.exp);
    const nextToken = this.issueToken({ ip: check.payload.ip || 'local', ...claims });
    return {
      ok: true,
      status: 200,
      token: nextToken,
      revokedJti: check.payload.jti,
      expiresInSeconds: Math.floor(this.ttlMs / 1000),
    };
  }
}
