#!/usr/bin/env node
/**
 * PC-CONTROL // Daily GitHub Ship Engine
 * Runs security tests, scans diff for accidental secrets/private IPs,
 * appends today's entry to DAILY_LOG.md, commits conventionally, and pushes.
 *
 * Usage:
 *   npm run ship -- --type feat --summary "QR pairing over Tailscale"
 *   npm run ship -- --dry-run --type feat --summary "Test run"
 */
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const ROOT = path.resolve(path.dirname(__filename), '..');

const SECRET_PATTERNS = [
  { name: 'GitHub Token', regex: /\bgh[pousr]_[A-Za-z0-9_]{20,}\b/ },
  { name: 'OpenAI/Anthropic Key', regex: /\bsk-[A-Za-z0-9]{20,}\b/ },
  { name: 'Private Key Block', regex: /-----BEGIN [A-Z ]*PRIVATE KEY-----/ },
  { name: 'Tailscale Private IP', regex: /\b100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d{1,3}\.\d{1,3}\b/ },
];

function parseArgs(argv) {
  const args = { type: 'feat', summary: '', dryRun: false, noPush: false };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--type' && argv[i + 1]) args.type = argv[++i];
    else if (a === '--summary' && argv[i + 1]) args.summary = argv[++i];
    else if (a === '--dry-run') args.dryRun = true;
    else if (a === '--no-push') args.noPush = true;
  }
  return args;
}

function runGit(gitArgs) {
  return execFileSync('git', gitArgs, { cwd: ROOT, encoding: 'utf8' }).trim();
}

function nextDayNumber(logText) {
  const matches = [...logText.matchAll(/^\|\s*(\d+)\s*\|/gm)];
  if (!matches.length) return 1;
  const maxDay = Math.max(...matches.map((m) => Number(m[1])));
  return maxDay + 1;
}

function scanFilesForSecrets() {
  const tracked = runGit(['ls-files']).split(/\r?\n/).filter(Boolean);
  const untracked = runGit(['ls-files', '--others', '--exclude-standard']).split(/\r?\n/).filter(Boolean);
  const files = [...new Set([...tracked, ...untracked])];
  const findings = [];

  for (const rel of files) {
    if (rel === 'scripts/daily-ship.mjs') continue;
    const full = path.join(ROOT, rel);
    if (!fs.existsSync(full) || fs.statSync(full).isDirectory()) continue;
    const content = fs.readFileSync(full, 'utf8');
    for (const rule of SECRET_PATTERNS) {
      if (rule.regex.test(content)) {
        findings.push(`${rel} -> ${rule.name}`);
      }
    }
  }
  return findings;
}

function main() {
  const args = parseArgs(process.argv.slice(2));
  if (!args.summary.trim()) {
    console.error('Uso: npm run ship -- --type feat --summary "Descripción de la mejora de hoy" [--dry-run]');
    process.exit(1);
  }

  console.log('[1/4] Ejecutando suite de pruebas de seguridad y módulos (npm test)...');
  const testFiles = fs
    .readdirSync(path.join(ROOT, 'tests'))
    .filter((f) => f.endsWith('.test.mjs'))
    .map((f) => path.join('tests', f));
  execFileSync(process.execPath, ['--test', ...testFiles], {
    cwd: ROOT,
    stdio: 'inherit',
    env: { ...process.env, PC_CONTROL_DRY_RUN: '1' },
  });

  console.log('[2/4] Escaneando repositorio contra fuga de secretos o IPs privadas...');
  const leaks = scanFilesForSecrets();
  if (leaks.length > 0) {
    console.error('ABORTADO: Se detectaron posibles datos sensibles:');
    for (const l of leaks) console.error(`  - ${l}`);
    process.exit(2);
  }
  console.log('      OK — Cero secretos o IPs privadas detectadas.');

  const logPath = path.join(ROOT, 'DAILY_LOG.md');
  const currentLog = fs.existsSync(logPath) ? fs.readFileSync(logPath, 'utf8') : '';
  const dayNum = nextDayNumber(currentLog);
  const dayStr = String(dayNum).padStart(2, '0');
  const today = new Date().toISOString().slice(0, 10);
  const cleanSummary = args.summary.replace(/\|/g, '-').trim();
  const commitMsg = `${args.type}(day-${dayStr}): ${cleanSummary}`;

  if (args.dryRun) {
    console.log(`[DRY-RUN] Entrada propuesta: | ${dayStr} | ${today} | \`${args.type}\` | ${cleanSummary} | PASS |`);
    console.log(`[DRY-RUN] Commit propuesto:  ${commitMsg}`);
    return;
  }

  console.log(`[3/4] Actualizando DAILY_LOG.md (Día ${dayStr})...`);
  const row = `| ${dayStr} | ${today} | \`${args.type}\` | ${cleanSummary} | PASS |\n`;
  fs.appendFileSync(logPath, row, 'utf8');

  console.log(`[4/4] Creando commit y sincronizando con GitHub...`);
  runGit(['add', '-A']);
  runGit(['commit', '-m', commitMsg]);
  if (!args.noPush) {
    runGit(['push', 'origin', 'main']);
    console.log(`✅ Día ${dayStr} publicado en GitHub: "${commitMsg}"`);
  } else {
    console.log(`✅ Día ${dayStr} commiteado localmente (--no-push): "${commitMsg}"`);
  }
}

main();
