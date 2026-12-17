# DAILY BUILD LOG — `pc-control`

Registro verificable de entregas diarias. Cada entrada pasa pruebas automatizadas (`npm test`) y escaneo anti-secretos antes de subir a GitHub.

| Día | Fecha | Tipo | Entrega Verificada | Tests |
| --- | --- | --- | --- | --- |
| 01 | 2026-12-10 | `feat` | Núcleo inicial: agente Windows seguro (PIN + HMAC-SHA256 + rate limit), bloqueo remoto `LockWorkStation`, control multimedia, inspector de ventanas, PWA móvil táctica, CI GitHub Actions y CLI `daily-ship` | PASS |
| 02 | 2026-12-11 | `feat` | Emparejamiento por código QR en consola (ISO/IEC 18004 zero-dependency), autodetección de IP Tailscale/LAN y endpoint autenticado /api/pairing sin exponer secretos | PASS |
| 03 | 2026-12-12 | `feat` | Portapapeles bidireccional seguro (GET/POST/DELETE /api/clipboard via stdin sin inyeccion, limite 16 KB y cero fuga en auditoria) + tarjeta tactil en la PWA movil | PASS |
| 04 | 2026-12-13 | `feat` | Monitor de procesos top, telemetria NVIDIA RTX (carga, VRAM, temp/watts) y alerta tactil de RAM baja en /api/resources + PWA movil | PASS |
| 05 | 2026-12-14 | `feat` | Modo Panico / Privacidad 1-Toque atomico (silencia audio, minimiza ventanas, limpia portapapeles y bloquea Windows con aislamiento de fallos) en POST /api/actions/panic + PWA movil | PASS |
| 06 | 2026-12-15 | `feat` | Streaming SSE en tiempo real (GET /api/stream con auth por header HMAC, push instantaneo de auditoria, limite de conexiones y reconexion con backoff en la PWA) | PASS |
| 07 | 2026-12-16 | `feat` | Refactor de seguridad Auth (rotacion /api/auth/rotate, revocacion anti-replay /api/auth/logout, CSP estricto, limites de headers/buckets) + suite de fuzzing de Auth | PASS |
| 08 | 2026-12-17 | `feat` | Lanzador seguro de aplicaciones por lista blanca (GET/POST /api/launcher, spawn detached shell=false sin argumentos arbitrarios ni fuga de rutas) + grilla tactil en PWA | PASS |
