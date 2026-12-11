# PC-CONTROL // Mobile-to-PC Tactical Deck

[![CI — Security & Unit Tests](https://github.com/NICOLASDRAWN/pc-control/actions/workflows/ci.yml/badge.svg)](https://github.com/NICOLASDRAWN/pc-control/actions/workflows/ci.yml)

**Controla, supervisa y bloquea tu computador desde el celular en menos de un segundo** sobre tu red privada (Tailscale / LAN), sin depender de servidores de terceros ni exponer puertos a internet.

Construido día a día en público por **Nicolás Monroy (`NICOLASDRAWN`)**.

---

## Arquitectura (Zero-Dependency Core)

```text
[ Celular — PWA Instalable ]
        │  HTTPS / Tailscale Private Mesh
        │  X-PCControl-Token (HMAC-SHA256)
        ▼
[ Agente Local Windows — Node.js 20+ ]
   ├── Auth & Rate Limiter (timingSafeEqual + bloqueo 15m tras 5 fallos)
   ├── Telemetry Engine (CPU, RAM, uptime, sesión activa)
   ├── Safe Windows Actions (LockWorkStation, display sleep, media, ventanas)
   └── Append-Only Audit Trail (logs/audit.jsonl — local, gitignored)
```

## Características — Día 2 (v0.2.0)
- **Emparejamiento rápido por Código QR en consola (`npm run pair`)**: encoder ISO/IEC 18004 zero-dependency + autodetección de IP privada Tailscale (RFC 6598 CGNAT) o LAN, sin incluir jamás tu PIN ni tokens en el QR o los logs.
- **Endpoint autenticado `GET /api/pairing`** con QR SVG limpio para compartir el acceso dentro de tu red privada.
- **Bloqueo instantáneo remoto (`LockWorkStation`)** con prevención de doble toque y ciclo de estado de 4 fases (`idle` → `loading` → `success` → `error`).
- **Autenticación por PIN + Token HMAC-SHA256** con comparación en tiempo constante y protección anti fuerza bruta (`429 Too Many Requests`).
- **PWA Móvil táctica** instalable en Android/iOS con diseño industrial de alto contraste y telemetría en vivo.
- **Control multimedia y suspensión segura de pantalla** sin dependencias nativas pesadas.
- **Inspector de ventanas abiertas** para ver qué aplicaciones están corriendo en tu PC desde el teléfono.
- **Motor `daily-ship` (`npm run ship`)**: ejecuta tests, escanea contra fuga accidental de secretos/IPs privadas, actualiza `DAILY_LOG.md`, crea commit convencional y hace `git push`.

## Inicio Rápido

```bash
# 1. Clonar
git clone https://github.com/NICOLASDRAWN/pc-control.git
cd pc-control

# 2. Configurar variables locales (nunca subir .env)
copy .env.example .env
# Edita PC_CONTROL_PIN y PC_CONTROL_HOST (usa tu IP privada de Tailscale o 127.0.0.1)

# 3. Correr pruebas de seguridad
npm test

# 4. Iniciar el agente
npm start
```

Abre `http://<TU_IP_TAILSCALE>:4789` desde el navegador de tu celular y selecciona **Añadir a pantalla de inicio** para instalarlo como app.

## Flujo de Entrega Diaria (`daily-ship`)

```bash
npm run ship -- --type feat --summary "Descripción concreta de la mejora de hoy"
```

## Seguridad
- Este repositorio **nunca** incluye archivos `.env`, tokens, PINs reales, logs de auditoría ni direcciones IP privadas.
- El agente enlaza por defecto únicamente a `127.0.0.1` hasta que configures explícitamente tu interfaz privada (Tailscale/LAN).
- Consulta [ROADMAP.md](./ROADMAP.md) y [DAILY_LOG.md](./DAILY_LOG.md) para ver el progreso diario.
