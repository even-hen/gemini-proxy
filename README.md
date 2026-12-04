# gemini-proxy

Reverse proxy, TLS gateway, and bidirectional privacy masker for **Gemini CLI** (`@google/gemini-cli`), inspired by [seredavin/claude-proxy](https://github.com/seredavin/claude-proxy).

Gives Gemini CLI access to Google Gemini API (`generativelanguage.googleapis.com`) and Google Code Assist (`cloudcode-pa.googleapis.com`) from isolated networks without direct internet access.

## Features

- **Dual Gemini CLI protocol support.** Automatically routes `/v1beta/*` / `/v1/*` requests to `generativelanguage.googleapis.com` and `/v1internal*` (Google OAuth / Code Assist) requests to `cloudcode-pa.googleapis.com` on the edge node, or forwards all traffic through a single upstream in multi-hop proxy chains.
- **Two auth modes (`oauth` and `apikey`).**
  - `oauth` (default): Google credentials (OAuth `ya29...` token or client-held `GEMINI_API_KEY`) stay on the client; the gateway validates only `X-Gateway-Key`.
  - `apikey`: Clients authenticate with a gateway token (`GEMINI_API_KEY=<GATEWAY_TOKEN>`); the gateway injects the real Google API key (`--api-key`) before forwarding upstream.
- **Four TLS sources (`auto`, `files`, `self`, `none`).**
  - `auto`: Built-in ACME HTTP-01 client (Let's Encrypt) with automatic renewal.
  - `files`: Existing PEM cert/key with automatic reload on mtime change and SAN/expiry warnings.
  - `self`: Built-in pure Node.js ECDSA P-256 X.509 v3 self-signed certificate generator with SAN (no external `openssl` binary required).
  - `none`: Plain HTTP restricted strictly to loopback (`127.0.0.1`, `::1`, `localhost`).
- **Labeled gateway tokens & per-label upstream routing.** Multi-token access control (`team-a:hex,ci:hex`) with constant-time verification, access logs showing only the token label, and `--upstream-routes` / `--upstream-route-keys` for proxy chaining.
- **One-command local hop (`gemini-proxy local`).** Starts a loopback `--tls none` proxy on `127.0.0.1:0`, sets Gemini CLI environment variables, runs `gemini`, and tears down the proxy on exit.
- **Bidirectional IP, hostname, and secret masking.** Replaces internal IPv4/IPv6 addresses (preserving `/24` and `/64` subnet structure), internal hostnames, Google (`AIza...`), Anthropic, OpenAI, GitHub, AWS, Slack, JWT, PEM keys, and custom literals/regexes with surrogates in requests, and restores original values in JSON and streaming SSE responses (`streamGenerateContent?alt=sse`), including split chunks and `functionCall.args`. Supports deterministic keyed surrogates (`--mask-key-file`) and encrypted opaque tags (`--mask-tags` + `gemini-proxy unmask`).
- **Unbuffered SSE streaming & tracing.** Long timeouts (600s response header and stall limits), `HTTP_PROXY`/`HTTPS_PROXY`/`NO_PROXY` support for corporate upstreams, and `--trace-dir` debugging.

## Build & Install

Requires Node.js >= 20.

```bash
npm install
npm run build
npm test
```

Optionally link globally:

```bash
npm link
```

## Quick Start

### 1. API Key mode (`--mode apikey`)

On the edge host (with internet access to `generativelanguage.googleapis.com`):

```bash
TOKEN=$(node dist/src/cli.js gen-token --label dev)

node dist/src/cli.js run \
  --mode apikey \
  --domain proxy.example.com \
  --tls self \
  --tokens "$TOKEN" \
  --api-key "AIzaYourRealGeminiApiKey"
```

On the isolated client machine (Linux/macOS):

```bash
export GOOGLE_GEMINI_BASE_URL=https://proxy.example.com:9443
export GEMINI_API_KEY=<GATEWAY_TOKEN>
export GEMINI_TELEMETRY_ENABLED=false
export NODE_EXTRA_CA_CERTS=/path/to/fullchain.pem   # if using --tls self or internal CA
gemini
```

On Windows PowerShell (print with `node dist/src/cli.js client-env --shell powershell ...`):

```powershell
$env:GOOGLE_GEMINI_BASE_URL = "https://proxy.example.com:9443"
$env:GEMINI_API_KEY = "<GATEWAY_TOKEN>"
$env:GEMINI_TELEMETRY_ENABLED = "false"
$env:NODE_EXTRA_CA_CERTS = "C:\path\to\fullchain.pem"
gemini
```

### 2. Google OAuth / Code Assist mode (`--mode oauth`)

On the edge host (stores **no** Google credentials):

```bash
node dist/src/cli.js run \
  --mode oauth \
  --domain proxy.example.com \
  --tls auto \
  --acme-email admin@example.com \
  --tokens "dev:<GATEWAY_TOKEN>"
```

On the isolated client machine:

```bash
export CODE_ASSIST_ENDPOINT=https://proxy.example.com:9443
export GOOGLE_GEMINI_BASE_URL=https://proxy.example.com:9443
export GEMINI_CLI_CUSTOM_HEADERS="X-Gateway-Key: <GATEWAY_TOKEN>"
export GOOGLE_GENAI_USE_GCA=true
export GOOGLE_CLOUD_ACCESS_TOKEN="ya29...."
export GEMINI_TELEMETRY_ENABLED=false
gemini
```

Or for client-held `GEMINI_API_KEY` (`AIza...`) through an `--mode oauth` gateway, unset `GOOGLE_GENAI_USE_GCA` and set `GEMINI_API_KEY=AIza...` alongside `GEMINI_CLI_CUSTOM_HEADERS="X-Gateway-Key: <GATEWAY_TOKEN>"`.

### 3. Local loopback hop (`gemini-proxy local`)

Chain a local loopback proxy (with optional local masking rules so secrets never leave your laptop even to an internal edge proxy):

```bash
node dist/src/cli.js local \
  --mode apikey \
  --upstream https://edge.example.com:9443 \
  --upstream-key "<EDGE_TOKEN>" \
  --mask-rules ./mask.rules
```

## Masking Rules Format

Create a rules file (e.g. `mask.rules`):

```text
ip private
host *.corp.local
host gitlab-prod
secret my-internal-token
regex DBPASS password=([^\s]+)
```

Generate a deterministic masking key:

```bash
node dist/src/cli.js gen-mask-key > mask.key
chmod 600 mask.key
```

Run with `--mask-rules mask.rules --mask-key-file mask.key` (and optionally `--mask-tags` for `<<m:cat:token>>` tags, decryptable offline with `node dist/src/cli.js unmask --mask-key-file mask.key`).

## Commands

| Command | Description |
|---|---|
| `run` | Start the gateway server (default) |
| `local` | Start a loopback hop (`--tls none`) and launch `gemini` |
| `client-env` | Print client environment exports (`--shell bash\|powershell`) |
| `gen-token` | Generate a 64-char hex gateway token (`--label <name>`) |
| `gen-mask-key` | Generate a base64 masking key |
| `unmask` | Decrypt `<<m:...>>` tags from `stdin` |
| `gen-cert` | Generate a self-signed PEM cert/key pair with SAN |
| `install` | Install and start Linux systemd service (`/etc/gemini-proxy/gemini-proxy.env`) |
| `uninstall` | Stop and remove systemd service (`--purge` removes config/state) |
| `version` | Print version |
