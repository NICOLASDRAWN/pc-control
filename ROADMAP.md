# ROADMAP — 30 Días de Ingeniería Real (`pc-control`)

Regla de oro: **1 mejora real, probada y segura cada día**. Cero commits vacíos.

## Semana 1 — Núcleo Seguro & Control Esencial
- [x] **Día 01 (2026-12-10):** Arquitectura base zero-dependency, Auth PIN + HMAC-SHA256 + rate limiter, bloqueo instantáneo de Windows, telemetría en vivo, PWA móvil táctica, CI en GitHub Actions y motor `daily-ship`.
- [x] **Día 02 (2026-12-11):** Emparejamiento rápido por **Código QR en consola** (detecta automáticamente la IP de Tailscale sin imprimir secretos en logs).
- [x] **Día 03 (2026-12-12):** **Portapapeles Bidireccional** (enviar texto/enlaces del celular al portapapeles del PC y leer texto seguro del PC al celular).
- [x] **Día 04 (2026-12-13):** **Monitor de Procesos Top & Consumo RAM/GPU** (NVIDIA RTX telemetry + alerta de RAM baja en el celular).
- [x] **Día 05 (2026-12-14):** **Modo Pánico / Privacidad 1-Toque** (silencia audio + minimiza ventanas + bloquea Windows en una sola acción atómica).
- [x] **Día 06 (2026-12-15):** **WebSockets / SSE en tiempo real** para telemetría continua sin polling agresivo.
- [x] **Día 07 (2026-12-16):** **Refactor de Seguridad & Suite de Fuzzing de Auth** (pruebas de headers malformados, replay, expiración y rotación de token).

## Semana 2 — Productividad Remota & Automatización
- [x] **Día 08 (2026-12-17):** **Lanzador Seguro por Lista Blanca** (abrir apps pre-aprobadas como Chrome, VS Code o Spotify desde el teléfono; cero ejecución arbitraria).
- [ ] **Día 09:** **Temporizador de Bloqueo / Suspensión Programada** (ej. "bloquear en 15 minutos").
- [ ] **Día 10:** **Vista Previa de Pantalla Difuminada** (captura bajo demanda con blur opcional y expiración inmediata en RAM).
- [ ] **Día 11:** **Notificaciones Push de Inicio de Sesión / Desbloqueo** (aviso cuando alguien desbloquea tu PC mientras estás lejos).
- [ ] **Día 12:** **Perfiles de Energía Windows** (Alto Rendimiento / Equilibrado / Ahorro desde el móvil).
- [ ] **Día 13:** **Historial de Auditoría Filtrable en la PWA** con exportación local en JSON/CSV.
- [ ] **Día 14:** **Service Worker Offline & Caching Táctico** para apertura instantánea de la PWA.

## Semana 3 — Ecosistema, Multi-Equipo & Integración
- [ ] **Día 15:** **Selector Multi-Host** (controlar varios PCs en tu red Tailscale desde una sola PWA).
- [ ] **Día 16:** **Integración con Viernes OS / Webhook local** para disparar acciones por voz desde WhatsApp.
- [ ] **Día 17:** **Wake-on-LAN (WoL)** para encender equipos de la red local.
- [ ] **Día 18:** **Atajos Rápidos Personalizables** (macros seguras por lista blanca).
- [ ] **Día 19:** **Panel de Estado de Red & Latencia Tailscale** en la app móvil.
- [ ] **Día 20:** **Autenticación TOTP (2FA opcional)** compatible con Google Authenticator.
- [ ] **Día 21:** **Empaquetado CLI & Instalador Windows (Servicio / Inicio automático)**.

## Semana 4 — Pulido Comercial & Documentación v1.0
- [ ] **Día 22–28:** Pruebas E2E, accesibilidad WCAG 2.2 AA, internacionalización ES/EN, hardening CSP y release **v1.0.0**.
