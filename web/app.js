const TOKEN_KEY = 'pc_control_session_token';

const el = {
  connDot: document.getElementById('connDot'),
  connText: document.getElementById('connText'),
  authView: document.getElementById('authView'),
  deckView: document.getElementById('deckView'),
  loginForm: document.getElementById('loginForm'),
  pinInput: document.getElementById('pinInput'),
  loginBtn: document.getElementById('loginBtn'),
  authFeedback: document.getElementById('authFeedback'),
  hostBadge: document.getElementById('hostBadge'),
  uptimeLabel: document.getElementById('uptimeLabel'),
  btnStreamToggle: document.getElementById('btnStreamToggle'),
  ramValue: document.getElementById('ramValue'),
  ramBar: document.getElementById('ramBar'),
  cpuValue: document.getElementById('cpuValue'),
  heroFeedback: document.getElementById('heroFeedback'),
  optPanicClipboard: document.getElementById('optPanicClipboard'),
  optPanicDisplay: document.getElementById('optPanicDisplay'),
  panicSteps: document.getElementById('panicSteps'),
  windowsList: document.getElementById('windowsList'),
  auditList: document.getElementById('auditList'),
  auditCount: document.getElementById('auditCount'),
  clipInput: document.getElementById('clipInput'),
  clipBytes: document.getElementById('clipBytes'),
  clipFeedback: document.getElementById('clipFeedback'),
  clipUrlLink: document.getElementById('clipUrlLink'),
  ramAlertBanner: document.getElementById('ramAlertBanner'),
  gpuName: document.getElementById('gpuName'),
  gpuLoad: document.getElementById('gpuLoad'),
  gpuLoadBar: document.getElementById('gpuLoadBar'),
  gpuVram: document.getElementById('gpuVram'),
  gpuVramBar: document.getElementById('gpuVramBar'),
  gpuTempPower: document.getElementById('gpuTempPower'),
  procList: document.getElementById('procList'),
  btnSortRam: document.getElementById('btnSortRam'),
  btnSortCpu: document.getElementById('btnSortCpu'),
  launcherGrid: document.getElementById('launcherGrid'),
  launcherCount: document.getElementById('launcherCount'),
  launcherFeedback: document.getElementById('launcherFeedback'),
  rotateBtn: document.getElementById('rotateBtn'),
  logoutBtn: document.getElementById('logoutBtn'),
};

let currentResourceSort = 'memory';
let liveAuditEntries = [];
let streamEnabled = true;
let streamAbort = null;
let streamReconnectTimer = null;
let streamRetryDelayMs = 2000;

function getToken() {
  return sessionStorage.getItem(TOKEN_KEY) || '';
}

function setToken(token) {
  if (token) sessionStorage.setItem(TOKEN_KEY, token);
  else sessionStorage.removeItem(TOKEN_KEY);
}

// Jakob Nielsen 4-state async button controller (idle -> loading -> success/error -> auto-reset)
async function runButtonAction(button, fn, successLabel = 'LISTO') {
  if (button.disabled) return;
  const original = button.dataset.label || button.textContent.trim();
  button.disabled = true;
  button.setAttribute('aria-busy', 'true');
  button.dataset.state = 'loading';
  button.innerHTML = `<span class="spinner" aria-hidden="true"></span><span>EJECUTANDO...</span>`;

  try {
    const result = await fn();
    button.dataset.state = 'success';
    button.textContent = `✓ ${successLabel}`;
    setTimeout(() => {
      button.dataset.state = 'idle';
      button.textContent = original;
      button.disabled = false;
      button.removeAttribute('aria-busy');
    }, 2500);
    return result;
  } catch (err) {
    button.dataset.state = 'error';
    button.textContent = `✕ REINTENTAR`;
    setTimeout(() => {
      button.dataset.state = 'idle';
      button.textContent = original;
      button.disabled = false;
      button.removeAttribute('aria-busy');
    }, 2800);
    throw err;
  }
}

async function api(path, options = {}) {
  const headers = {
    'Content-Type': 'application/json',
    ...(options.headers || {}),
  };
  const token = getToken();
  if (token) headers['X-PCControl-Token'] = token;

  const res = await fetch(path, { ...options, headers });
  const data = await res.json().catch(() => ({ ok: false, error: 'Respuesta inválida' }));
  if (res.status === 401 && path !== '/api/auth/login') {
    setToken('');
    showAuth('Sesión expirada. Ingresa tu PIN nuevamente.', true);
    throw new Error(data.error || 'No autorizado');
  }
  if (!res.ok) {
    throw new Error(data.error || `Error HTTP ${res.status}`);
  }
  return data;
}

function formatUptime(sec) {
  const h = Math.floor(sec / 3600);
  const m = Math.floor((sec % 3600) / 60);
  return `${h}h ${m}m`;
}

function showAuth(message = '', isError = false) {
  el.deckView.classList.add('hidden');
  el.rotateBtn?.classList.add('hidden');
  el.logoutBtn.classList.add('hidden');
  el.authView.classList.remove('hidden');
  el.authFeedback.textContent = message;
  el.authFeedback.className = `feedback ${isError ? 'error' : ''}`;
  el.pinInput.focus();
}

function showDeck() {
  el.authView.classList.add('hidden');
  el.deckView.classList.remove('hidden');
  el.rotateBtn?.classList.remove('hidden');
  el.logoutBtn.classList.remove('hidden');
}

async function checkHealth() {
  try {
    const h = await fetch('/api/health').then((r) => r.json());
    el.connDot.className = 'dot online';
    el.connText.textContent = h.dryRun ? 'ONLINE // SIM' : 'ONLINE';
  } catch {
    el.connDot.className = 'dot error';
    el.connText.textContent = 'SIN CONEXIÓN';
  }
}

async function loadLauncherApps() {
  if (!el.launcherGrid) return;
  const res = await api('/api/launcher');
  const apps = res.apps || [];
  if (el.launcherCount) {
    const avail = apps.filter((a) => a.available).length;
    el.launcherCount.textContent = `${avail}/${apps.length} DISPONIBLES`;
  }
  el.launcherGrid.innerHTML = apps
    .map(
      (a) =>
        `<button type="button" class="btn btn-app" data-app-id="${escapeHtml(a.id)}" data-available="${a.available ? 'true' : 'false'}" data-label="${escapeHtml(a.label)}" ${a.available ? '' : 'disabled'}>` +
        `<span class="app-cat">${escapeHtml(a.category)}</span>` +
        `<span>${escapeHtml(a.label)}</span>` +
        `</button>`,
    )
    .join('');

  el.launcherGrid.querySelectorAll('[data-app-id]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      if (btn.dataset.available !== 'true') return;
      const appId = btn.dataset.appId;
      el.launcherFeedback.textContent = '';
      try {
        const out = await runButtonAction(
          btn,
          () => api('/api/launcher', { method: 'POST', body: JSON.stringify({ appId }) }),
          'ABIERTA',
        );
        el.launcherFeedback.textContent = out.message;
        el.launcherFeedback.className = 'feedback ok';
      } catch (err) {
        el.launcherFeedback.textContent = err.message;
        el.launcherFeedback.className = 'feedback error';
      }
    });
  });
}

async function refreshResources(sortBy = currentResourceSort) {
  const res = await api(`/api/resources?limit=8&sort=${encodeURIComponent(sortBy)}`);
  if (el.ramAlertBanner && res.alert) {
    el.ramAlertBanner.textContent = res.alert.message;
    el.ramAlertBanner.className = `alert-strip ${res.alert.level || 'ok'}`;
  }
  if (res.gpu?.available) {
    el.gpuName.textContent = res.gpu.name;
    el.gpuLoad.textContent = `${res.gpu.utilizationPercent}%`;
    el.gpuLoadBar.style.width = `${Math.min(100, res.gpu.utilizationPercent)}%`;
    el.gpuVram.textContent = `${res.gpu.vramUsedMb} / ${res.gpu.vramTotalMb} MB`;
    el.gpuVramBar.style.width = `${Math.min(100, res.gpu.vramUsedPercent)}%`;
    const temp = res.gpu.temperatureC !== null ? `${res.gpu.temperatureC}°C` : '—';
    const power = res.gpu.powerWatts !== null ? `${res.gpu.powerWatts}W` : '—';
    el.gpuTempPower.textContent = `${temp} · ${power}`;
  } else if (el.gpuName) {
    el.gpuName.textContent = 'GPU NVIDIA';
    el.gpuLoad.textContent = 'N/D';
    el.gpuLoadBar.style.width = '0%';
    el.gpuVram.textContent = 'Sin GPU NVIDIA';
    el.gpuVramBar.style.width = '0%';
    el.gpuTempPower.textContent = '—';
  }
  const procs = res.processes || [];
  if (el.procList) {
    el.procList.innerHTML = procs.length
      ? procs
          .map(
            (p) =>
              `<li class="list-item"><span>${escapeHtml(p.name)} <small style="color:var(--muted)">#${p.pid}</small></span><span>${p.memoryMb} MB · ${p.cpuSeconds}s CPU</span></li>`,
          )
          .join('')
      : '<li class="list-item"><span>Sin procesos reportados</span><span>—</span></li>';
  }
  return res;
}

function renderTelemetry(t) {
  if (!t) return;
  el.hostBadge.textContent = `HOST ${t.hostname.toUpperCase()}`;
  el.uptimeLabel.textContent = `UPTIME ${formatUptime(t.uptimeSeconds)}`;
  el.ramValue.textContent = `${t.memory.usedGb} / ${t.memory.totalGb} GB`;
  el.ramBar.style.width = `${Math.min(100, t.memory.usedPercent)}%`;
  el.cpuValue.textContent = `${t.cpuCores} Hilos`;
}

function renderAuditEntries(entries) {
  liveAuditEntries = Array.isArray(entries) ? entries.slice(0, 20) : [];
  el.auditCount.textContent = `${liveAuditEntries.length} EVENTOS`;
  el.auditList.innerHTML = liveAuditEntries.length
    ? liveAuditEntries.slice(0, 10).map((e) => {
        const time = new Date(e.ts).toLocaleTimeString('es-CO', { hour: '2-digit', minute: '2-digit', second: '2-digit' });
        return `<li class="list-item"><span>${escapeHtml(e.action)} (${escapeHtml(e.status)})</span><span>${time}</span></li>`;
      }).join('')
    : '<li class="list-item"><span>Sin eventos recientes</span><span>—</span></li>';
}

function stopLiveStream() {
  if (streamReconnectTimer) {
    clearTimeout(streamReconnectTimer);
    streamReconnectTimer = null;
  }
  if (streamAbort) {
    streamAbort.abort();
    streamAbort = null;
  }
}

function updateStreamUi(connected, labelText = null) {
  if (el.btnStreamToggle) {
    el.btnStreamToggle.textContent = streamEnabled ? 'SSE ON' : 'SSE OFF';
    el.btnStreamToggle.classList.toggle('active', streamEnabled && connected);
  }
  if (labelText && el.connText) {
    el.connText.textContent = labelText;
    el.connDot.className = connected ? 'dot online' : 'dot';
  }
}

function handleSseEvent(eventName, rawData) {
  let payload;
  try {
    payload = JSON.parse(rawData);
  } catch {
    return;
  }
  if (eventName === 'snapshot') {
    if (payload.telemetry) renderTelemetry(payload.telemetry);
    if (payload.alert && el.ramAlertBanner) {
      el.ramAlertBanner.textContent = payload.alert.message;
      el.ramAlertBanner.className = `alert-strip ${payload.alert.level || 'ok'}`;
    }
    if (Array.isArray(payload.audit)) renderAuditEntries(payload.audit);
  } else if (eventName === 'telemetry') {
    if (payload.telemetry) renderTelemetry(payload.telemetry);
    if (payload.alert && el.ramAlertBanner) {
      el.ramAlertBanner.textContent = payload.alert.message;
      el.ramAlertBanner.className = `alert-strip ${payload.alert.level || 'ok'}`;
    }
  } else if (eventName === 'audit' && payload.entry) {
    renderAuditEntries([payload.entry, ...liveAuditEntries]);
  }
}

async function startLiveStream() {
  stopLiveStream();
  const token = getToken();
  if (!streamEnabled || !token) {
    updateStreamUi(false, streamEnabled ? null : 'SSE PAUSADO');
    return;
  }

  const controller = new AbortController();
  streamAbort = controller;

  try {
    const res = await fetch('/api/stream?interval=3000', {
      headers: { 'X-PCControl-Token': token, Accept: 'text/event-stream' },
      signal: controller.signal,
    });

    if (res.status === 401) {
      setToken('');
      stopLiveStream();
      showAuth('Sesión expirada. Ingresa tu PIN nuevamente.', true);
      return;
    }
    if (!res.ok || !res.body) {
      throw new Error(`SSE HTTP ${res.status}`);
    }

    streamRetryDelayMs = 2000;
    updateStreamUi(true, 'SSE EN VIVO');

    const reader = res.body.getReader();
    const decoder = new TextDecoder();
    let buffer = '';

    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, { stream: true });
      const blocks = buffer.split('\n\n');
      buffer = blocks.pop() || '';
      for (const block of blocks) {
        let evName = 'message';
        const dataLines = [];
        for (const line of block.split(/\r?\n/)) {
          if (line.startsWith('event:')) evName = line.slice(6).trim();
          else if (line.startsWith('data:')) dataLines.push(line.slice(5).trimStart());
        }
        if (dataLines.length > 0) {
          handleSseEvent(evName, dataLines.join('\n'));
        }
      }
    }
  } catch (err) {
    if (err?.name === 'AbortError') return;
  }

  if (streamEnabled && getToken()) {
    updateStreamUi(false, 'RECONECTANDO...');
    const wait = streamRetryDelayMs;
    streamRetryDelayMs = Math.min(8000, streamRetryDelayMs * 2);
    streamReconnectTimer = setTimeout(() => void startLiveStream(), wait);
  }
}

async function refreshTelemetryAndAudit() {
  const [telRes, audRes] = await Promise.all([
    api('/api/telemetry'),
    api('/api/audit'),
  ]);
  renderTelemetry(telRes.telemetry);
  renderAuditEntries(audRes.entries || []);
}

function escapeHtml(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;');
}

el.loginForm.addEventListener('submit', async (ev) => {
  ev.preventDefault();
  el.authFeedback.textContent = '';
  try {
    await runButtonAction(el.loginBtn, async () => {
      const res = await api('/api/auth/login', {
        method: 'POST',
        body: JSON.stringify({ pin: el.pinInput.value }),
      });
      setToken(res.token);
      el.pinInput.value = '';
    }, 'ACCESO OK');
    showDeck();
    await Promise.all([
      refreshTelemetryAndAudit(),
      refreshResources().catch(() => {}),
      loadLauncherApps().catch(() => {}),
    ]);
    void startLiveStream();
  } catch (err) {
    el.authFeedback.textContent = err.message;
    el.authFeedback.className = 'feedback error';
  }
});

document.getElementById('btnLock').addEventListener('click', async (ev) => {
  const btn = ev.currentTarget;
  try {
    const res = await runButtonAction(btn, () => api('/api/actions/lock', { method: 'POST' }), 'PC BLOQUEADO');
    el.heroFeedback.textContent = res.message;
    await refreshTelemetryAndAudit();
  } catch (err) {
    el.heroFeedback.textContent = err.message;
  }
});

document.getElementById('btnPanic')?.addEventListener('click', async (ev) => {
  const btn = ev.currentTarget;
  try {
    const payload = {
      muteAudio: true,
      minimizeWindows: true,
      clearClipboard: Boolean(el.optPanicClipboard?.checked),
      displayOff: Boolean(el.optPanicDisplay?.checked),
    };
    const res = await runButtonAction(
      btn,
      () => api('/api/actions/panic', { method: 'POST', body: JSON.stringify(payload) }),
      'PRIVACIDAD ACTIVA',
    );
    el.heroFeedback.textContent = res.message;
    if (el.panicSteps && Array.isArray(res.steps)) {
      const done = res.steps
        .filter((s) => s.status === 'ok')
        .map((s) => `✓ ${s.id.replace(/_/g, ' ')}`)
        .join(' · ');
      el.panicSteps.textContent = `${done} (${res.durationMs} ms)`;
      el.panicSteps.classList.remove('hidden');
    }
    await refreshTelemetryAndAudit();
  } catch (err) {
    el.heroFeedback.textContent = err.message;
  }
});

document.getElementById('btnDisplayOff').addEventListener('click', async (ev) => {
  const btn = ev.currentTarget;
  try {
    const res = await runButtonAction(btn, () => api('/api/actions/display-off', { method: 'POST' }), 'PANTALLA OFF');
    el.heroFeedback.textContent = res.message;
    await refreshTelemetryAndAudit();
  } catch (err) {
    el.heroFeedback.textContent = err.message;
  }
});

document.getElementById('btnRefresh').addEventListener('click', async (ev) => {
  const btn = ev.currentTarget;
  try {
    await runButtonAction(btn, refreshTelemetryAndAudit, 'ACTUALIZADO');
    el.heroFeedback.textContent = 'Telemetría sincronizada con el equipo.';
  } catch (err) {
    el.heroFeedback.textContent = err.message;
  }
});

document.querySelectorAll('[data-media]').forEach((btn) => {
  btn.addEventListener('click', async () => {
    const command = btn.dataset.media;
    try {
      const res = await runButtonAction(btn, () => api('/api/actions/media', {
        method: 'POST',
        body: JSON.stringify({ command }),
      }), 'OK');
      el.heroFeedback.textContent = res.message;
      await refreshTelemetryAndAudit();
    } catch (err) {
      el.heroFeedback.textContent = err.message;
    }
  });
});

document.getElementById('btnWindows').addEventListener('click', async (ev) => {
  const btn = ev.currentTarget;
  try {
    const res = await runButtonAction(btn, () => api('/api/actions/windows'), 'LISTO');
    const wins = res.windows || [];
    el.windowsList.innerHTML = wins.length
      ? wins.map((w) => `<li class="list-item"><span>${escapeHtml(w.title)}</span><span>${escapeHtml(w.process)}</span></li>`).join('')
      : '<li class="list-item"><span>Sin ventanas visibles</span><span>0</span></li>';
    await refreshTelemetryAndAudit();
  } catch (err) {
    el.heroFeedback.textContent = err.message;
  }
});

el.rotateBtn?.addEventListener('click', async () => {
  try {
    const res = await api('/api/auth/rotate', { method: 'POST' });
    if (res.token) {
      setToken(res.token);
      el.heroFeedback.textContent = 'Token de sesión rotado (token anterior revocado).';
      if (streamEnabled) void startLiveStream();
    }
  } catch (err) {
    el.heroFeedback.textContent = err.message;
  }
});

el.logoutBtn.addEventListener('click', async () => {
  stopLiveStream();
  try {
    await api('/api/auth/logout', { method: 'POST' });
  } catch {
    // Best-effort server-side revocation before clearing local session
  }
  setToken('');
  showAuth('Sesión revocada y cerrada.');
});

el.btnStreamToggle?.addEventListener('click', () => {
  streamEnabled = !streamEnabled;
  if (streamEnabled) {
    void startLiveStream();
  } else {
    stopLiveStream();
    updateStreamUi(false, 'ONLINE // MANUAL');
  }
});

// Bidirectional Clipboard handlers
function updateClipCounter() {
  if (!el.clipInput || !el.clipBytes) return;
  const bytes = new TextEncoder().encode(el.clipInput.value).length;
  el.clipBytes.textContent = `${bytes} / 16384 B`;
}

function setClipUrl(url) {
  if (!el.clipUrlLink) return;
  if (url && (url.startsWith('https://') || url.startsWith('http://'))) {
    el.clipUrlLink.href = url;
    el.clipUrlLink.classList.remove('hidden');
  } else {
    el.clipUrlLink.href = '#';
    el.clipUrlLink.classList.add('hidden');
  }
}

el.clipInput?.addEventListener('input', updateClipCounter);

document.getElementById('btnClipPush')?.addEventListener('click', async (ev) => {
  const btn = ev.currentTarget;
  const text = el.clipInput.value;
  el.clipFeedback.textContent = '';
  try {
    const res = await runButtonAction(btn, () => api('/api/clipboard', {
      method: 'POST',
      body: JSON.stringify({ text }),
    }), 'ENVIADO');
    el.clipFeedback.textContent = res.message;
    el.clipFeedback.className = 'feedback ok';
    setClipUrl(res.url);
    await refreshTelemetryAndAudit();
  } catch (err) {
    el.clipFeedback.textContent = err.message;
    el.clipFeedback.className = 'feedback error';
  }
});

document.getElementById('btnClipPull')?.addEventListener('click', async (ev) => {
  const btn = ev.currentTarget;
  el.clipFeedback.textContent = '';
  try {
    const res = await runButtonAction(btn, () => api('/api/clipboard'), 'LEÍDO');
    el.clipInput.value = res.text || '';
    updateClipCounter();
    setClipUrl(res.url);
    let copiedMobile = false;
    if (res.text && navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(res.text).then(() => { copiedMobile = true; }).catch(() => {});
    }
    el.clipFeedback.textContent = res.text
      ? `Leído del PC (${res.bytes} B)${copiedMobile ? ' y copiado en tu dispositivo.' : '.'}${res.truncated ? ' [truncado a 16 KB]' : ''}`
      : 'El portapapeles del PC está vacío.';
    el.clipFeedback.className = 'feedback ok';
    await refreshTelemetryAndAudit();
  } catch (err) {
    el.clipFeedback.textContent = err.message;
    el.clipFeedback.className = 'feedback error';
  }
});

document.getElementById('btnClipClear')?.addEventListener('click', async (ev) => {
  const btn = ev.currentTarget;
  el.clipFeedback.textContent = '';
  try {
    const res = await runButtonAction(btn, () => api('/api/clipboard', { method: 'DELETE' }), 'VACIADO');
    el.clipInput.value = '';
    updateClipCounter();
    setClipUrl(null);
    el.clipFeedback.textContent = res.message;
    el.clipFeedback.className = 'feedback ok';
    await refreshTelemetryAndAudit();
  } catch (err) {
    el.clipFeedback.textContent = err.message;
    el.clipFeedback.className = 'feedback error';
  }
});

// Resources (Top Processes & GPU RTX) handlers
function setResourceSort(sort) {
  currentResourceSort = sort === 'cpu' ? 'cpu' : 'memory';
  el.btnSortRam?.classList.toggle('active', currentResourceSort === 'memory');
  el.btnSortCpu?.classList.toggle('active', currentResourceSort === 'cpu');
}

el.btnSortRam?.addEventListener('click', async () => {
  setResourceSort('memory');
  await refreshResources('memory').catch(() => {});
});

el.btnSortCpu?.addEventListener('click', async () => {
  setResourceSort('cpu');
  await refreshResources('cpu').catch(() => {});
});

document.getElementById('btnResources')?.addEventListener('click', async (ev) => {
  const btn = ev.currentTarget;
  try {
    await runButtonAction(btn, () => refreshResources(currentResourceSort), 'ACTUALIZADO');
    await refreshTelemetryAndAudit();
  } catch (err) {
    el.heroFeedback.textContent = err.message;
  }
});

// Boot sequence
await checkHealth();
if (getToken()) {
  try {
    showDeck();
    await Promise.all([
      refreshTelemetryAndAudit(),
      refreshResources().catch(() => {}),
      loadLauncherApps().catch(() => {}),
    ]);
    void startLiveStream();
  } catch {
    showAuth();
  }
} else {
  showAuth();
}
