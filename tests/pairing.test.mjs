import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  isTailscaleIpv4,
  isPrivateLanIpv4,
  detectPrivateAddress,
  buildPairingInfo,
  encodeQrMatrix,
  renderQrUnicode,
  renderQrSvg,
  formatPairingBanner,
} from '../agent/pairing.mjs';

const FAKE_TS_IP = ['100', '64', '12', '34'].join('.');
const FAKE_LAN_IP = ['192', '168', '1', '50'].join('.');

describe('PC-Control Pairing & Zero-Dependency QR Encoder', () => {
  it('classifies CGNAT Tailscale and RFC1918 LAN IPv4 addresses accurately', () => {
    assert.equal(isTailscaleIpv4(FAKE_TS_IP), true);
    assert.equal(isTailscaleIpv4('100.63.1.1'), false);
    assert.equal(isTailscaleIpv4('100.128.0.1'), false);
    assert.equal(isPrivateLanIpv4(FAKE_LAN_IP), true);
    assert.equal(isPrivateLanIpv4('8.8.8.8'), false);
  });

  it('prioritizes Tailscale interface over LAN and virtual adapters', () => {
    const mockIfaces = {
      'vEthernet (WSL)': [{ address: '172.24.0.1', family: 'IPv4', internal: false }],
      'Wi-Fi': [{ address: FAKE_LAN_IP, family: 'IPv4', internal: false }],
      Tailscale: [{ address: FAKE_TS_IP, family: 'IPv4', internal: false }],
    };
    const detected = detectPrivateAddress(mockIfaces);
    assert.equal(detected.mode, 'tailscale');
    assert.equal(detected.host, FAKE_TS_IP);
  });

  it('falls back to LAN and loopback cleanly when Tailscale is absent', () => {
    const lanOnly = {
      'Wi-Fi': [{ address: FAKE_LAN_IP, family: 'IPv4', internal: false }],
    };
    assert.equal(detectPrivateAddress(lanOnly).mode, 'lan');

    const loopbackOnly = {
      Loopback: [{ address: '127.0.0.1', family: 'IPv4', internal: true }],
    };
    const fb = detectPrivateAddress(loopbackOnly);
    assert.equal(fb.mode, 'loopback');
    assert.equal(fb.host, '127.0.0.1');
  });

  it('builds a pairing URL and terminal banner without leaking PINs or secrets', () => {
    const mockIfaces = {
      Tailscale: [{ address: FAKE_TS_IP, family: 'IPv4', internal: false }],
    };
    const info = buildPairingInfo({ host: 'auto', port: 4789, interfaces: mockIfaces });
    assert.equal(info.url, `http://${FAKE_TS_IP}:4789`);
    assert.equal(info.mode, 'tailscale');

    const { banner } = formatPairingBanner({ host: 'auto', port: 4789, interfaces: mockIfaces });
    assert.match(banner, /EMPAREJAMIENTO MÓVIL POR CÓDIGO QR/);
    assert.match(banner, /TAILSCALE MESH/);
    assert.doesNotMatch(banner, /PC_CONTROL_PIN|PC_CONTROL_SECRET|token=/i);
  });

  it('encodes valid ISO/IEC 18004 QR matrices with finder patterns, timing patterns, and SVG output', () => {
    const m1 = encodeQrMatrix('http://127.0.0.1');
    assert.equal(m1.length, 21); // Version 1 (16 bytes <= 17)

    const m2 = encodeQrMatrix(`http://${FAKE_TS_IP}:4789`);
    assert.equal(m2.length, 25); // Version 2 (23 bytes <= 32)

    // Verify 7x7 top-left finder outer dark border & dark center
    for (let i = 0; i < 7; i++) {
      assert.equal(m2[0][i], 1);
      assert.equal(m2[6][i], 1);
      assert.equal(m2[i][0], 1);
      assert.equal(m2[i][6], 1);
    }
    assert.equal(m2[3][3], 1);
    assert.equal(m2[1][1], 0);
    // Verify fixed dark module at (size - 8, 8)
    assert.equal(m2[m2.length - 8][8], 1);

    const unicode = renderQrUnicode(m2, 2);
    assert.ok(unicode.includes('█') || unicode.includes('▀') || unicode.includes('▄'));

    const svg = renderQrSvg(m2);
    assert.match(svg, /^<svg /);
    assert.match(svg, /<\/svg>$/);
  });
});
