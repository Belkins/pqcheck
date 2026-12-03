# PQCheck

**Live Post-Quantum TLS, SSH & Dec 2, 2026 NSA Advisory Grader + Top 100+ B2B SaaS PQC Index.**

PQCheck measures real, primary TLS 1.3 and SSH handshakes against public endpoints using Go 1.26 `crypto/tls` (native RFC 10024 `X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`) and raw SSH `KEXINIT` packet parsing. It grades endpoints under the **December 2, 2026 NSA/CISA/ONCD PQC advisory rubric** — including the `P-256` / `Ed25519` leaf-certificate inversion that legacy SSL scanners miss — and generates edge-matched 10-minute copy-paste fixes plus shareable `1200x630` SVG/PNG scorecards.

---

## Project Layout

```text
pqcheck/
├── probe/                      # Go 1.26 zero-dependency TLS/SSH/MX probe engine + HTTP API (:4322)
├── data/
│   ├── schema.ts               # Shared TypeScript interfaces for API & snapshot
│   └── saas-index-2026-12-03.json  # Live-scanned Top 100+ B2B SaaS & AI APIs PQC Index
├── web/                        # Vite + React 19 + TypeScript + Tailwind v4 frontend (:4321)
├── Dockerfile                  # Multi-target build (`--target probe` and `--target web`)
└── docker-compose.yml          # One-command full local stack (:4321 web + :4322 probe API)
```

---

## 1-Command Local Run

### Option A: Docker Compose (Recommended)

```bash
docker compose up --build
```

- **Web App:** `http://127.0.0.1:4321` (proxies `/api/*` directly to the Go probe container)
- **Probe API:** `http://127.0.0.1:4322/api/health`

### Option B: Local Go + Node (Development)

**Terminal 1 — Start the Go 1.26 Probe API (`:4322`):**

```bash
cd probe
go test ./...
go run . -mode=serve
```

**Terminal 2 — Start the Frontend (`:4321`):**

```bash
cd web
npm install
npm run dev
```

To refresh the pre-scanned Top 100+ SaaS PQC Index snapshot live:

```bash
cd probe
go run . -mode=scan-index -out=../data/saas-index-2026-12-03.json -workers=14
```

---

## Probe & Lead Intake API Endpoints

| Method & Path | Description |
| :--- | :--- |
| `GET /api/health` | Engine liveness, version, and UTC timestamp |
| `GET /api/index` | Serves `data/saas-index-2026-12-03.json` |
| `GET /api/scan?domain=<host>&ssh=0\|1&mx=0\|1` | Live SSRF-safe TLS 1.3 + optional SSH (`:22`) & MX probe |
| `POST /api/leads` | Validated, rate-limited lead & Sprint intake (`16KB` body cap, `5/10m` per-IP limit, honeypot protection, append-only `0600` JSONL + stdout log + optional webhook) |
| `GET /api/leads` | Fail-closed admin export requiring `Authorization: Bearer <PQCHECK_ADMIN_TOKEN>` (returns `403` whenever unset or mismatched) |

**SSRF Protections:** Every `/api/scan` call validates strict hostname syntax, resolves DNS before dialing, and blocks loopback (`127.0.0.0/8`, `::1`), RFC 1918 private networks (`10/8`, `172.16/12`, `192.168/16`), link-local / cloud metadata (`169.254/16`, `fe80::/10`), and ULA (`fc00::/7`) ranges with a 6-second timeout and concurrency semaphore.

---

## Environment Variables

### Probe Backend (`probe/` — Railway / Fly.io / Docker)

| Variable | Default | Purpose |
| :--- | :--- | :--- |
| `PORT` | `4322` | HTTP listen port |
| `PQCHECK_INDEX_PATH` | `../data/saas-index-2026-12-03.json` | Path to pre-scanned SaaS index JSON |
| `PQCHECK_LEADS_PATH` | `/tmp/pqcheck-leads.jsonl` | Append-only `0600` JSONL file for `POST /api/leads` (structured summaries also emit to stdout for durable Railway logs) |
| `PQCHECK_LEAD_WEBHOOK_URL` | *(unset)* | Optional Slack / Discord / Zapier / n8n webhook URL notified asynchronously (`4s` timeout) on every valid lead |
| `PQCHECK_ADMIN_TOKEN` | *(unset — fail-closed `403`)* | Bearer token enabling `GET /api/leads` admin export |

### Frontend (`web/` — Vercel / Cloudflare Pages / Vite)

| Variable | Default | Purpose |
| :--- | :--- | :--- |
| `PUBLIC_PROBE_API_URL` | `http://127.0.0.1:4322` | Base URL for `/api/*` calls; set to `same-origin` behind Vercel rewrites or NGINX |
| `PUBLIC_STRIPE_DRIFT_URL` | *(unset)* | Optional Stripe Payment Link shown on Drift Monitoring cards & intake receipts |
| `PUBLIC_STRIPE_SPRINT_URL` | *(unset)* | Optional Stripe Payment Link shown on 72-Hour PQC Sprint cards & intake receipts |

---

## Open-Source Companion: ZeroCBOM

Pair PQCheck's external TLS/SSH probing with **[ZeroCBOM](https://github.com/Belkins/zerocbom)** for zero-egress local repository and IaC cryptography scanning (`--numbers-only` mode, CycloneDX 1.7 + SARIF 2.1.0 outputs, GitHub Action, and local stdio MCP server for Claude Code, Codex, and Antigravity).

---

## Production Deployment

### 1. Deploy Probe API (`probe/`) to Railway or Fly.io

- **Railway:** Create a new service pointing at this repo with Dockerfile target `probe` (or set `DOCKERFILE_TARGET=probe`), expose port `4322` (Railway injects `PORT` automatically), and verify `GET /api/health`.
- **Fly.io:**
  ```bash
  fly launch --dockerfile Dockerfile --build-target probe --internal-port 4322
  fly deploy --build-target probe
  ```

### 2. Deploy Static Frontend (`web/`) to Vercel or Cloudflare Pages

Set root directory to `pqcheck` (or `web/` if `data/` is copied in CI) with:

- **Build command:** `cd web && npm ci && npm run build`
- **Output directory:** `web/dist`
- **Environment variable:** `PUBLIC_PROBE_API_URL=https://<your-probe-api-domain>`

If `PUBLIC_PROBE_API_URL` is unreachable or omitted, the frontend automatically falls back cleanly to the bundled `data/saas-index-2026-12-03.json` snapshot in read-only Snapshot Mode.

---

## Grading Rubric (Dec 2, 2026 NSA / CISA / ONCD Advisory)

| Grade | Criteria |
| :--- | :--- |
| **A** | TLS 1.3 Hybrid PQ KEX live (`X25519MLKEM768` / `SecP256r1MLKEM768`) + non-256-bit ECC interim-safe leaf (`RSA-3072+` / `P-384` / `ML-DSA`) |
| **A-** | TLS 1.3 Hybrid PQ KEX live + `P-256` / `Ed25519` leaf cert flagged for inventory ahead of WebPKI ML-DSA / Merkle Tree Certificates |
| **B** | Hybrid PQ KEX live with minor configuration caveats (e.g., HTTPS/SSH split or missing HSTS) |
| **C** | Classical-only TLS 1.3 (Harvest Now, Decrypt Later exposed) + interim-safe leaf cert |
| **D** | Classical-only TLS 1.3 (HNDL exposed) + Dec 2 NSA `P-256` / `Ed25519` leaf flag |
| **F** | TLS 1.2 or lower, legacy weak cipher, or unreachable handshake |

*Scope note: PQCheck reports point-in-time handshake telemetry, not a formal compliance certification. AES-256 symmetric encryption, full 64-step SHA-256, and standard WebPKI operations are not broken today.*
