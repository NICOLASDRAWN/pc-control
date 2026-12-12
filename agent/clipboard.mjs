import { spawn, execFile } from 'node:child_process';
import { promisify } from 'node:util';

const execFileAsync = promisify(execFile);

export const MAX_CLIPBOARD_BYTES = 16 * 1024; // 16 KB UTF-8 hard safety cap

/**
 * Validates and sanitizes clipboard text without mutating legitimate UTF-8 characters,
 * quotes, or code snippets. Rejects non-strings, null bytes, and payloads > 16 KB.
 */
export function validateClipboardText(raw) {
  if (typeof raw !== 'string') {
    return { ok: false, status: 400, error: 'El campo text debe ser una cadena de texto.' };
  }
  if (raw.includes('\0')) {
    return { ok: false, status: 400, error: 'El texto contiene caracteres nulos no permitidos.' };
  }
  // Remove unsafe ASCII control chars while preserving \t (0x09), \n (0x0A), \r (0x0D)
  const cleaned = raw.replace(/[\x01-\x08\x0B\x0C\x0E-\x1F\x7F]/g, '');
  if (cleaned.trim().length === 0) {
    return { ok: false, status: 400, error: 'Escribe o pega texto antes de enviarlo al PC.' };
  }
  const bytes = Buffer.byteLength(cleaned, 'utf8');
  if (bytes > MAX_CLIPBOARD_BYTES) {
    return {
      ok: false,
      status: 413,
      error: `El texto supera el límite seguro de ${MAX_CLIPBOARD_BYTES} bytes (${bytes} B).`,
    };
  }
  return { ok: true, text: cleaned, bytes };
}

/**
 * Extracts a safe http(s) URL if the entire trimmed clipboard text is a valid web link.
 * Explicitly blocks javascript:, data:, file:, vbscript:, etc.
 */
export function extractSafeUrl(text) {
  if (typeof text !== 'string') return null;
  const trimmed = text.trim();
  if (!trimmed || /\s/.test(trimmed) || trimmed.length > 2048) return null;
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol === 'http:' || parsed.protocol === 'https:') {
      return parsed.toString();
    }
    return null;
  } catch {
    return null;
  }
}

/**
 * Writes UTF-8 text to the Windows clipboard safely via stdin (zero shell string interpolation).
 */
export function writeWindowsClipboard(text) {
  return new Promise((resolve, reject) => {
    const script =
      '[Console]::InputEncoding = [System.Text.Encoding]::UTF8; ' +
      '$val = [Console]::In.ReadToEnd(); ' +
      'Set-Clipboard -Value $val';

    const child = spawn('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', script], {
      stdio: ['pipe', 'pipe', 'pipe'],
      windowsHide: true,
    });

    let stderr = '';
    const timer = setTimeout(() => {
      child.kill();
      reject(new Error('CLIPBOARD_WRITE_TIMEOUT'));
    }, 6000);

    child.stderr.on('data', (chunk) => {
      stderr += chunk.toString('utf8');
    });
    child.on('error', (err) => {
      clearTimeout(timer);
      reject(err);
    });
    child.on('close', (code) => {
      clearTimeout(timer);
      if (code === 0) resolve();
      else reject(new Error(stderr.trim() || `CLIPBOARD_WRITE_EXIT_${code}`));
    });

    child.stdin.write(text, 'utf8');
    child.stdin.end();
  });
}

/**
 * Reads UTF-8 plain text from the Windows clipboard with a strict byte cap.
 */
export async function readWindowsClipboard() {
  const script =
    '[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; ' +
    '$v = Get-Clipboard -Raw -ErrorAction SilentlyContinue; ' +
    'if ($null -ne $v) { [Console]::Out.Write($v) }';

  const { stdout } = await execFileAsync(
    'powershell.exe',
    ['-NoProfile', '-NonInteractive', '-Command', script],
    { timeout: 6000, maxBuffer: MAX_CLIPBOARD_BYTES * 4, windowsHide: true },
  );

  const rawBuf = Buffer.from(stdout || '', 'utf8');
  if (rawBuf.length > MAX_CLIPBOARD_BYTES) {
    return {
      text: rawBuf.subarray(0, MAX_CLIPBOARD_BYTES).toString('utf8'),
      bytes: MAX_CLIPBOARD_BYTES,
      truncated: true,
    };
  }
  return {
    text: stdout || '',
    bytes: rawBuf.length,
    truncated: false,
  };
}

/**
 * Clears the Windows clipboard for immediate privacy protection.
 */
export async function clearWindowsClipboard() {
  await execFileAsync(
    'powershell.exe',
    ['-NoProfile', '-NonInteractive', '-Command', 'Set-Clipboard -Value $null'],
    { timeout: 5000, windowsHide: true },
  );
}
