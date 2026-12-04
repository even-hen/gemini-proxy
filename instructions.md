# Gemini Proxy — Step-by-Step Setup Guide

This guide walks through setting up **`gemini-proxy`** and running **Gemini CLI** (`@google/gemini-cli`) behind it in an isolated or proxied network.

---

## Step 1: Install Gemini CLI & Build `gemini-proxy`

Install `@google/gemini-cli` on your client machine (while you have internet access or from an internal registry):

```powershell
npm install -g @google/gemini-cli
```

In this repository (`d:\Projects\httprox`), build and optionally link `gemini-proxy` globally so you can run `gemini-proxy` directly instead of `node dist/src/cli.js`:

```powershell
npm install
npm run build
npm link
```

> If you deploy to a Linux edge server, copy this repo there and run `npm install && npm run build && npm link` as well.

---

## Step 2: Choose Your Auth Mode

Pick how Gemini CLI will authenticate through the gateway:

- **Option A — API Key mode (`--mode apikey`, simplest for isolated networks):**
  - The **edge proxy** stores your Google Gemini API key (`AIza...`).
  - Clients only hold a gateway token and do not need browser login or OAuth token refreshes.
- **Option B — Google OAuth / Code Assist mode (`--mode oauth`):**
  - The **edge proxy** stores **no** Google credentials.
  - Clients send `X-Gateway-Key` along with their own `GOOGLE_CLOUD_ACCESS_TOKEN` (or client-held `GEMINI_API_KEY`).

---

## Step 3: Start the Edge Proxy (Machine with Internet Access)

1. **Generate a gateway token:**

   ```bash
   gemini-proxy gen-token --label dev
   # outputs: dev:<64-char-hex>
   ```

2. **Start the gateway** using the TLS option that matches your edge host:

   - **Public domain with port 80 open (Let's Encrypt `--tls auto` + Linux systemd):**

     ```bash
     # Option A: API Key mode
     sudo gemini-proxy install \
       --mode apikey \
       --domain proxy.example.com \
       --tls auto \
       --acme-email admin@example.com \
       --tokens "dev:<HEX_TOKEN>" \
       --api-key "AIzaYourRealGeminiApiKey"

     # OR Option B: OAuth / Code Assist mode
     sudo gemini-proxy install \
       --mode oauth \
       --domain proxy.example.com \
       --tls auto \
       --acme-email admin@example.com \
       --tokens "dev:<HEX_TOKEN>"
     ```

     *(If not installing as a Linux systemd service, replace `sudo gemini-proxy install` with `gemini-proxy run` and specify `--state-dir ./proxy-state`.)*

   - **Internal hostname or IP without a public domain (`--tls self`):**

     ```bash
     gemini-proxy run \
       --mode apikey \
       --domain 192.168.1.50 \
       --tls self \
       --state-dir ./proxy-state \
       --tokens "dev:<HEX_TOKEN>" \
       --api-key "AIzaYourRealGeminiApiKey"
     ```

     Copy `./proxy-state/self-signed/fullchain.pem` to your client machines so Node.js trusts the certificate.

3. **Verify the gateway health endpoint:**

   ```bash
   curl https://proxy.example.com:9443/healthz
   # Expected output: ok
   ```

   *(For `--tls self`, pass `--cacert fullchain.pem` to `curl`.)*

---

## Step 4: Configure & Run Gemini CLI on the Client Machine

You can print ready-to-paste environment variables from the edge configuration with:

- **Linux / macOS:** `gemini-proxy client-env --shell bash`
- **Windows PowerShell:** `gemini-proxy client-env --shell powershell`

### Option A (`--mode apikey`)

**Windows PowerShell:**

```powershell
$env:GOOGLE_GEMINI_BASE_URL = "https://proxy.example.com:9443"
$env:CODE_ASSIST_ENDPOINT = "https://proxy.example.com:9443"
$env:GEMINI_API_KEY = "<HEX_TOKEN>"
$env:GEMINI_CLI_CUSTOM_HEADERS = "X-Gateway-Key: <HEX_TOKEN>"
$env:GEMINI_TELEMETRY_ENABLED = "false"
# Only required when using --tls self or an internal CA:
$env:NODE_EXTRA_CA_CERTS = "C:\path\to\fullchain.pem"

gemini
```

**Linux / macOS (Bash/Zsh):**

```bash
export GOOGLE_GEMINI_BASE_URL=https://proxy.example.com:9443
export CODE_ASSIST_ENDPOINT=https://proxy.example.com:9443
export GEMINI_API_KEY=<HEX_TOKEN>
export GEMINI_CLI_CUSTOM_HEADERS="X-Gateway-Key: <HEX_TOKEN>"
export GEMINI_TELEMETRY_ENABLED=false
# Only required when using --tls self or an internal CA:
export NODE_EXTRA_CA_CERTS=/path/to/fullchain.pem

gemini
```

### Option B (`--mode oauth`)

Obtain an OAuth access token on a machine with browser/internet access (e.g., `gcloud auth print-access-token` or from cached Gemini CLI credentials) and set:

```bash
export CODE_ASSIST_ENDPOINT=https://proxy.example.com:9443
export GOOGLE_GEMINI_BASE_URL=https://proxy.example.com:9443
export GEMINI_CLI_CUSTOM_HEADERS="X-Gateway-Key: <HEX_TOKEN>"
export GOOGLE_GENAI_USE_GCA=true
export GOOGLE_CLOUD_ACCESS_TOKEN="ya29...."
export GEMINI_TELEMETRY_ENABLED=false
# Only required when using --tls self or an internal CA:
export NODE_EXTRA_CA_CERTS=/path/to/fullchain.pem

gemini
```

> **Tip:** If Gemini CLI prompts for an authentication method on first launch, choose **Use Gemini API Key** (Option A) or **Login with Google** (Option B). You can also store these variables in `~/.gemini/.env` so they persist across sessions.

---

## Step 5 (Optional): Enable Privacy Masking & Local Loopback Hop

To mask internal IPs, hostnames, and secrets on your own machine before traffic even leaves for the edge proxy:

1. Create `mask.rules`:

   ```text
   ip private
   host *.corp.local
   host gitlab-prod
   secret my-internal-secret
   ```

2. Generate a masking key (optional; ensures IP and hostname surrogates remain consistent across restarts):

   **Windows PowerShell:**
   ```powershell
   gemini-proxy gen-mask-key | Out-File -Encoding ascii mask.key
   ```

   **Linux / macOS:**
   ```bash
   gemini-proxy gen-mask-key > mask.key
   chmod 600 mask.key
   ```

3. Launch Gemini CLI through the local loopback hop:

   **Windows PowerShell:**
   ```powershell
   $env:NODE_EXTRA_CA_CERTS = "C:\path\to\edge-fullchain.pem" # if edge uses --tls self
   gemini-proxy local `
     --mode apikey `
     --upstream https://proxy.example.com:9443 `
     --upstream-key "<HEX_TOKEN>" `
     --mask-rules .\mask.rules `
     --mask-key-file .\mask.key
   ```

   **Linux / macOS:**
   ```bash
   export NODE_EXTRA_CA_CERTS=/path/to/edge-fullchain.pem # if edge uses --tls self
   gemini-proxy local \
     --mode apikey \
     --upstream https://proxy.example.com:9443 \
     --upstream-key "<HEX_TOKEN>" \
     --mask-rules ./mask.rules \
     --mask-key-file ./mask.key
   ```

---

## Step 6 (Optional): Troubleshoot with Request Tracing

If Gemini CLI fails to connect or a request needs inspection, start the gateway temporarily with `--trace-dir ./traces`:

```bash
gemini-proxy run ... --trace-dir ./traces
```

This writes per-request `*.client.request`, `*.upstream.request`, `*.upstream.response`, `*.client.response`, and `*.meta.json` files. Disable `--trace-dir` once debugging is complete since trace files contain raw unmasked request bodies.
