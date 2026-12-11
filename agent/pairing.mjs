/**
 * PC-CONTROL // Zero-Dependency Tailscale Auto-Discovery & Terminal QR Pairing
 * - Detects private Tailscale (RFC 6598 CGNAT) or LAN IPv4 automatically.
 * - Generates spec-compliant ISO/IEC 18004 QR Code (Versions 1-4, EC Level L, Byte mode).
 * - NEVER embeds PINs, HMAC secrets, or auth tokens inside pairing URLs or console logs.
 */
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

// ============================================================================
// 1. PRIVATE INTERFACE AUTO-DISCOVERY (TAILSCALE -> LAN -> LOOPBACK)
// ============================================================================
export function isTailscaleIpv4(ip) {
  if (typeof ip !== 'string') return false;
  const parts = ip.split('.').map(Number);
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return false;
  return parts[0] === 100 && parts[1] >= 64 && parts[1] <= 127;
}

export function isPrivateLanIpv4(ip) {
  if (typeof ip !== 'string') return false;
  const parts = ip.split('.').map(Number);
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return false;
  if (parts[0] === 10) return true;
  if (parts[0] === 172 && parts[1] >= 16 && parts[1] <= 31) return true;
  if (parts[0] === 192 && parts[1] === 168) return true;
  return false;
}

export function detectPrivateAddress(interfaces = os.networkInterfaces()) {
  const candidates = [];
  for (const [ifaceName, list] of Object.entries(interfaces || {})) {
    if (!Array.isArray(list)) continue;
    for (const addr of list) {
      const family = typeof addr.family === 'string' ? addr.family : String(addr.family);
      if (family !== 'IPv4' && family !== '4') continue;
      if (addr.internal) continue;
      if (isTailscaleIpv4(addr.address)) {
        candidates.push({ host: addr.address, mode: 'tailscale', iface: ifaceName, priority: 0 });
      } else if (isPrivateLanIpv4(addr.address)) {
        const isVirtual = /vEthernet|VirtualBox|VMware|WSL|Docker|Loopback/i.test(ifaceName);
        candidates.push({ host: addr.address, mode: 'lan', iface: ifaceName, priority: isVirtual ? 2 : 1 });
      }
    }
  }
  candidates.sort((a, b) => a.priority - b.priority);
  if (candidates.length > 0) {
    const best = candidates[0];
    return { host: best.host, mode: best.mode, iface: best.iface };
  }
  return { host: '127.0.0.1', mode: 'loopback', iface: 'loopback' };
}

export function buildPairingInfo({ host = 'auto', port = 4789, interfaces } = {}) {
  const cleanPort = Number(port) || 4789;
  let resolvedHost = String(host || '').trim();
  let mode = 'custom';
  let iface = 'configured';

  if (!resolvedHost || resolvedHost === 'auto' || resolvedHost === '0.0.0.0') {
    const detected = detectPrivateAddress(interfaces);
    resolvedHost = detected.host;
    mode = detected.mode;
    iface = detected.iface;
  } else if (isTailscaleIpv4(resolvedHost)) {
    mode = 'tailscale';
  } else if (isPrivateLanIpv4(resolvedHost)) {
    mode = 'lan';
  } else if (resolvedHost === '127.0.0.1' || resolvedHost === 'localhost') {
    mode = 'loopback';
  }

  // Pairing URL intentionally excludes PIN or session tokens to prevent shoulder-surfing/log leaks
  const url = `http://${resolvedHost}:${cleanPort}`;
  return { host: resolvedHost, port: cleanPort, mode, iface, url };
}

// ============================================================================
// 2. PURE ISO/IEC 18004 QR CODE ENCODER (VERSIONS 1-4, EC LEVEL L, BYTE MODE)
// ============================================================================
const QR_VERSIONS = [
  { version: 1, size: 21, dataCodewords: 19, ecCodewords: 7, maxBytes: 17, align: [] },
  { version: 2, size: 25, dataCodewords: 34, ecCodewords: 10, maxBytes: 32, align: [6, 18] },
  { version: 3, size: 29, dataCodewords: 55, ecCodewords: 15, maxBytes: 53, align: [6, 22] },
  { version: 4, size: 33, dataCodewords: 80, ecCodewords: 20, maxBytes: 78, align: [6, 26] },
];

// Precomputed 15-bit format strings (EC Level L = 01, Mask 0..7) per ISO/IEC 18004 Annex C
const FORMAT_BITS_L = [0x77c4, 0x72f3, 0x7daa, 0x789d, 0x662f, 0x6318, 0x6c41, 0x6976];

const GF_EXP = new Uint8Array(512);
const GF_LOG = new Uint8Array(256);
(() => {
  let x = 1;
  for (let i = 0; i < 255; i++) {
    GF_EXP[i] = x;
    GF_LOG[x] = i;
    x <<= 1;
    if (x & 0x100) x ^= 0x11d;
  }
  for (let i = 255; i < 512; i++) GF_EXP[i] = GF_EXP[i - 255];
})();

function gfMul(a, b) {
  if (a === 0 || b === 0) return 0;
  return GF_EXP[GF_LOG[a] + GF_LOG[b]];
}

function reedSolomonEcc(data, ecLen) {
  let gen = [1];
  for (let i = 0; i < ecLen; i++) {
    const next = new Array(gen.length + 1).fill(0);
    const factor = GF_EXP[i];
    for (let j = 0; j < gen.length; j++) {
      next[j] ^= gen[j];
      next[j + 1] ^= gfMul(gen[j], factor);
    }
    gen = next;
  }
  const rem = new Uint8Array(ecLen);
  for (const byte of data) {
    const lead = byte ^ rem[0];
    for (let i = 0; i < ecLen - 1; i++) rem[i] = rem[i + 1];
    rem[ecLen - 1] = 0;
    if (lead !== 0) {
      for (let i = 0; i < ecLen; i++) rem[i] ^= gfMul(gen[i + 1], lead);
    }
  }
  return Array.from(rem);
}

function buildCodewords(text, spec) {
  const bytes = Buffer.from(text, 'utf8');
  if (bytes.length > spec.maxBytes) {
    throw new Error(`QR payload exceeds capacity (${bytes.length} > ${spec.maxBytes} bytes).`);
  }
  const bits = [];
  const pushBits = (val, len) => {
    for (let i = len - 1; i >= 0; i--) bits.push((val >>> i) & 1);
  };

  // Byte mode indicator (0100) + 8-bit length + payload bytes
  pushBits(0b0100, 4);
  pushBits(bytes.length, 8);
  for (const b of bytes) pushBits(b, 8);

  const totalDataBits = spec.dataCodewords * 8;
  const terminator = Math.min(4, totalDataBits - bits.length);
  pushBits(0, terminator);
  while (bits.length % 8 !== 0) bits.push(0);

  const data = [];
  for (let i = 0; i < bits.length; i += 8) {
    let v = 0;
    for (let j = 0; j < 8; j++) v = (v << 1) | bits[i + j];
    data.push(v);
  }
  const padBytes = [0xec, 0x11];
  let padIdx = 0;
  while (data.length < spec.dataCodewords) {
    data.push(padBytes[padIdx % 2]);
    padIdx += 1;
  }

  const ecc = reedSolomonEcc(data, spec.ecCodewords);
  return [...data, ...ecc];
}

function applyMaskBit(mask, r, c) {
  switch (mask) {
    case 0: return (r + c) % 2 === 0;
    case 1: return r % 2 === 0;
    case 2: return c % 3 === 0;
    case 3: return (r + c) % 3 === 0;
    case 4: return (Math.floor(r / 2) + Math.floor(c / 3)) % 2 === 0;
    case 5: return ((r * c) % 2) + ((r * c) % 3) === 0;
    case 6: return (((r * c) % 2) + ((r * c) % 3)) % 2 === 0;
    case 7: return (((r + c) % 2) + ((r * c) % 3)) % 2 === 0;
    default: return false;
  }
}

function penaltyScore(grid) {
  const n = grid.length;
  let score = 0;
  for (let r = 0; r < n; r++) {
    let runColor = grid[r][0];
    let runLen = 1;
    for (let c = 1; c < n; c++) {
      if (grid[r][c] === runColor) {
        runLen += 1;
        if (runLen === 5) score += 3;
        else if (runLen > 5) score += 1;
      } else {
        runColor = grid[r][c];
        runLen = 1;
      }
    }
  }
  for (let c = 0; c < n; c++) {
    let runColor = grid[0][c];
    let runLen = 1;
    for (let r = 1; r < n; r++) {
      if (grid[r][c] === runColor) {
        runLen += 1;
        if (runLen === 5) score += 3;
        else if (runLen > 5) score += 1;
      } else {
        runColor = grid[r][c];
        runLen = 1;
      }
    }
  }
  for (let r = 0; r < n - 1; r++) {
    for (let c = 0; c < n - 1; c++) {
      const v = grid[r][c];
      if (v === grid[r][c + 1] && v === grid[r + 1][c] && v === grid[r + 1][c + 1]) {
        score += 3;
      }
    }
  }
  return score;
}

export function encodeQrMatrix(text) {
  const byteLen = Buffer.byteLength(String(text || ''), 'utf8');
  if (byteLen === 0) throw new Error('QR payload cannot be empty.');
  const spec = QR_VERSIONS.find((v) => byteLen <= v.maxBytes);
  if (!spec) {
    throw new Error(`QR payload too long (${byteLen} bytes, max 78 bytes).`);
  }

  const n = spec.size;
  const codewords = buildCodewords(String(text), spec);

  const isFunc = Array.from({ length: n }, () => Array(n).fill(false));
  const base = Array.from({ length: n }, () => Array(n).fill(0));

  const setFunc = (r, c, val) => {
    if (r >= 0 && r < n && c >= 0 && c < n) {
      isFunc[r][c] = true;
      base[r][c] = val ? 1 : 0;
    }
  };

  // Finder patterns + separators
  const drawFinder = (top, left) => {
    for (let dr = -1; dr <= 7; dr++) {
      for (let dc = -1; dc <= 7; dc++) {
        const r = top + dr;
        const c = left + dc;
        if (r < 0 || r >= n || c < 0 || c >= n) continue;
        const inBorder = dr === 0 || dr === 6 || dc === 0 || dc === 6;
        const inCenter = dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4;
        const inSep = dr === -1 || dr === 7 || dc === -1 || dc === 7;
        setFunc(r, c, !inSep && (inBorder || inCenter));
      }
    }
  };
  drawFinder(0, 0);
  drawFinder(0, n - 7);
  drawFinder(n - 7, 0);

  // Timing patterns
  for (let i = 8; i < n - 8; i++) {
    setFunc(6, i, i % 2 === 0);
    setFunc(i, 6, i % 2 === 0);
  }

  // Alignment pattern (Versions 2-4 have a single center at [align[1], align[1]])
  if (spec.align.length === 2) {
    const center = spec.align[1];
    for (let dr = -2; dr <= 2; dr++) {
      for (let dc = -2; dc <= 2; dc++) {
        const dark = Math.max(Math.abs(dr), Math.abs(dc)) !== 1;
        setFunc(center + dr, center + dc, dark);
      }
    }
  }

  // Reserve format info areas + dark module
  for (let i = 0; i <= 8; i++) {
    if (i !== 6) {
      setFunc(8, i, 0);
      setFunc(i, 8, 0);
    }
  }
  for (let i = 0; i < 8; i++) setFunc(8, n - 1 - i, 0);
  for (let i = 0; i < 7; i++) setFunc(n - 1 - i, 8, 0);
  setFunc(n - 8, 8, 1); // Fixed dark module

  // Place codeword bits in zigzag columns
  const bitStream = [];
  for (const cw of codewords) {
    for (let b = 7; b >= 0; b--) bitStream.push((cw >>> b) & 1);
  }

  const dataGrid = base.map((row) => row.slice());
  let bitIdx = 0;
  let upward = true;
  for (let right = n - 1; right >= 1; right -= 2) {
    if (right === 6) right = 5;
    for (let step = 0; step < n; step++) {
      const r = upward ? n - 1 - step : step;
      for (let dx = 0; dx < 2; dx++) {
        const c = right - dx;
        if (!isFunc[r][c]) {
          dataGrid[r][c] = bitIdx < bitStream.length ? bitStream[bitIdx++] : 0;
        }
      }
    }
    upward = !upward;
  }

  const placeFormatBits = (grid, mask) => {
    const bits = FORMAT_BITS_L[mask];
    const bitAt = (i) => (bits >>> i) & 1;
    // Top-left horizontal & vertical
    const coords1 = [
      [8, 0], [8, 1], [8, 2], [8, 3], [8, 4], [8, 5], [8, 7], [8, 8],
      [7, 8], [5, 8], [4, 8], [3, 8], [2, 8], [1, 8], [0, 8],
    ];
    for (let i = 0; i < 15; i++) {
      const [r, c] = coords1[i];
      grid[r][c] = bitAt(14 - i);
    }
    // Bottom-left vertical & top-right horizontal
    for (let i = 0; i < 7; i++) grid[n - 1 - i][8] = bitAt(14 - i);
    for (let i = 0; i < 8; i++) grid[8][n - 8 + i] = bitAt(7 - i);
  };

  let bestGrid = null;
  let bestScore = Infinity;
  for (let mask = 0; mask < 8; mask++) {
    const candidate = dataGrid.map((row, r) =>
      row.map((val, c) => (isFunc[r][c] ? val : (applyMaskBit(mask, r, c) ? val ^ 1 : val))),
    );
    placeFormatBits(candidate, mask);
    const sc = penaltyScore(candidate);
    if (sc < bestScore) {
      bestScore = sc;
      bestGrid = candidate;
    }
  }

  return bestGrid;
}

export function renderQrUnicode(matrix, quietZone = 2) {
  const n = matrix.length;
  const total = n + quietZone * 2;
  const at = (r, c) => {
    const mr = r - quietZone;
    const mc = c - quietZone;
    if (mr < 0 || mr >= n || mc < 0 || mc >= n) return 0;
    return matrix[mr][mc];
  };

  const lines = [];
  for (let r = 0; r < total; r += 2) {
    let line = '';
    for (let c = 0; c < total; c++) {
      const top = at(r, c);
      const bot = r + 1 < total ? at(r + 1, c) : 0;
      if (top && bot) line += '█';
      else if (top && !bot) line += '▀';
      else if (!top && bot) line += '▄';
      else line += ' ';
    }
    lines.push(line);
  }
  return lines.join('\n');
}

export function renderQrSvg(matrix, quietZone = 2, moduleSize = 6) {
  const n = matrix.length;
  const dim = (n + quietZone * 2) * moduleSize;
  const rects = [];
  for (let r = 0; r < n; r++) {
    for (let c = 0; c < n; c++) {
      if (matrix[r][c]) {
        rects.push(`<rect x="${(c + quietZone) * moduleSize}" y="${(r + quietZone) * moduleSize}" width="${moduleSize}" height="${moduleSize}"/>`);
      }
    }
  }
  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${dim} ${dim}" shape-rendering="crispEdges"><rect width="${dim}" height="${dim}" fill="#f4f4f0"/><g fill="#0a0a0c">${rects.join('')}</g></svg>`;
}

export function formatPairingBanner({ host = 'auto', port = 4789, interfaces } = {}) {
  const info = buildPairingInfo({ host, port, interfaces });
  const matrix = encodeQrMatrix(info.url);
  const qrText = renderQrUnicode(matrix, 2);
  const modeLabel = info.mode === 'tailscale'
    ? 'TAILSCALE MESH (PRIVADO)'
    : info.mode === 'lan'
      ? 'LAN PRIVADA'
      : info.mode.toUpperCase();

  return {
    info,
    matrix,
    banner: [
      '',
      '╔══════════════════════════════════════════════════════╗',
      '║  PC-CONTROL // EMPAREJAMIENTO MÓVIL POR CÓDIGO QR    ║',
      '╚══════════════════════════════════════════════════════╝',
      `  URL:   ${info.url}`,
      `  Red:   ${modeLabel} (${info.iface})`,
      '  Nota:  Tu PIN y token HMAC NUNCA se incluyen en el QR.',
      '',
      qrText,
      '',
    ].join('\n'),
  };
}

// CLI execution: `npm run pair`
const __filename = fileURLToPath(import.meta.url);
if (process.argv[1] && path.resolve(process.argv[1]) === __filename) {
  const host = process.env.PC_CONTROL_HOST || 'auto';
  const port = Number(process.env.PC_CONTROL_PORT || 4789);
  const { banner } = formatPairingBanner({ host, port });
  console.log(banner);
}
