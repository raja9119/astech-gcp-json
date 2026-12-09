# GCP Auto-Key

Zero-external-dependency (pure Python 3.12 stdlib) local web application and production-ready service that automates Google Cloud Service Account provisioning and JSON key generation in a 5-step pipeline.

## Key Security & Architecture Guarantees

- **Zero Server Key Retention (Burn-After-Download)**:
  - Generated private keys are **never** written to disk, SQLite, or logs.
  - Keys live strictly in volatile process RAM (`bytearray`) with a 120-second TTL.
  - On the **first** `GET /api/provision/download/{job_id}` request, the key is atomically popped from RAM and its `bytearray` buffer is overwritten with zeros in-place. Any subsequent download attempt returns `410 Gone`.
  - Production Gunicorn runs as a single process with 64 threads (`-w 1 -k gthread --threads 64`) so all request threads share volatile RAM keys without writing keys to disk.
- **Pure Python 3.12 stdlib locally** (`python run.py` requires zero `pip install` dependencies).
- **SQLite WAL shared state & visitor store** (`app/state_store.py`) for OAuth states, sessions, non-sensitive provisioning job metadata, and `user_visits` tracking (`email`, `name`, `picture`, `auth_type`, `last_ip`, `user_agent`, `first_seen_at`, `last_seen_at`, `visit_count`, plus non-sensitive `last_project_id`/`last_sa_email`/`last_provision_status` — explicitly drops any legacy `ephemeral_keys` table on startup and never stores private keys).
- **Traffic control for up to 5,000 users**:
  - Token-bucket rate limiter (`app/rate_limiter.py`) with `TRUST_PROXY=1` support (`X-Forwarded-For` / `X-Real-IP`) and `429` + `Retry-After`.
  - Bounded `ThreadPoolExecutor` concurrency (`MAX_CONCURRENT_JOBS=100`, `MAX_QUEUED_JOBS=500`) with `503 Service Unavailable` load shedding.
  - Gzip response compression, static asset caching, and security headers (`nosniff`, `DENY`, `Referrer-Policy`, `Strict-Transport-Security`).
- **Google OAuth 2.0 Authorization Code + PKCE** (`openid email profile https://www.googleapis.com/auth/cloud-platform`) with HTTP-only `SameSite=Lax` (and `Secure` over HTTPS) session cookies.
- **Instant Demo Mode** (`?demo=1`) to preview the entire 5-step provisioning and JSON download flow offline.

## 5-Step Automated GCP Pipeline

1. **Enable APIs**: Enables `iam.googleapis.com`, `orgpolicy.googleapis.com`, `serviceusage.googleapis.com`, `aiplatform.googleapis.com`, and `cloudresourcemanager.googleapis.com`.
2. **Organization Policies**: Lists Org Policy v2 constraints matching `apikey` and `DisableServiceAccountKeyCreation` and sets `enforce: false` on the project (downgrades gracefully to a warning if `roles/orgpolicy.policyAdmin` is not granted).
3. **Service Account**: Creates or reuses the target service account in `projects/{project_id}/serviceAccounts`.
4. **IAM Roles**: Resolves and grants `roles/serviceusage.serviceUsageConsumer`, `roles/iam.serviceAccountUser`, and **Agent Platform Administrator** (discovered dynamically from `iam.googleapis.com/v1/roles`, falling back to `roles/aiplatform.admin`).
5. **JSON Key Creation**: Generates an RSA-2048 JSON credentials key and stages it ephemerally in volatile RAM bound to `(job_id, session_id)` for one-time burn-on-download delivery.

## Setup: Google OAuth 2.0 Client ID

1. Open [Google Cloud Console -> APIs & Services -> Credentials](https://console.cloud.google.com/apis/credentials).
2. Configure the **OAuth consent screen**:
   - **Local / personal testing**: Add your Google account as a Test User while the app is in Testing mode.
   - **Public users (5k+ traffic on a custom domain)**: You **must** publish your OAuth Consent Screen to **Production** and complete **Google OAuth App Verification** for the `https://www.googleapis.com/auth/cloud-platform` sensitive/restricted scope, otherwise Google caps Testing apps to 100 test users and shows an "unverified app" block.
3. Click **Create Credentials -> OAuth client ID** (**Web application**):
   - **Authorized JavaScript origins**: `http://localhost:8765` (local) or `https://keys.yourdomain.com` (production)
   - **Authorized redirect URIs**: `http://localhost:8765/auth/callback` (local) or `https://keys.yourdomain.com/auth/callback` (production)
4. Provide credentials either via the UI **OAuth Setup** modal (stored in `config.json`) or via environment variables (`GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, `PUBLIC_BASE_URL`).

## Running Locally (Zero Pip Dependencies)

Requires **Python 3.12+**:

```bash
python run.py
```

Open [http://localhost:8765](http://localhost:8765) in your browser.

To run on a custom port:

```powershell
$env:PORT = "9000"
python run.py
```

## Production Deployment (Custom Domain + 5,000-User Traffic)

### Option A: Docker Compose + Caddy (Automatic Let's Encrypt HTTPS)

1. Point your domain DNS `A` record (e.g. in Namecheap Advanced DNS) for `keys.yourdomain.com` (or `@`) to your VPS public IP (ports `80` and `443` open).
2. Copy `.env.example` to `.env` and fill in your domain and OAuth settings:
   ```bash
   cp .env.example .env
   ```
   Set `DOMAIN=keys.yourdomain.com`, `PUBLIC_BASE_URL=https://keys.yourdomain.com`, `GOOGLE_CLIENT_ID`, and `GOOGLE_CLIENT_SECRET`.
3. Launch the stack:
   ```bash
   docker compose up -d --build
   ```
   Caddy automatically provisions and renews TLS certificates, enables gzip/zstd compression, and forwards `X-Forwarded-Proto` / `X-Real-IP` to Gunicorn (`-w 1 -k gthread --threads 64`, keeping volatile RAM keys strictly in memory while SQLite WAL `state.db` tracks sessions and user visits).

### Option B: Gunicorn + Nginx

1. Install production packages in a virtual environment:
   ```bash
   pip install -r requirements-prod.txt
   ```
2. Run Gunicorn bound to localhost with `TRUST_PROXY=1` and `PUBLIC_BASE_URL=https://keys.yourdomain.com`:
   ```bash
   TRUST_PROXY=1 PUBLIC_BASE_URL=https://keys.yourdomain.com DATA_DIR=./data \
     gunicorn --bind 127.0.0.1:8765 -w 1 -k gthread --threads 64 --timeout 180 wsgi:application
   ```
3. Use `deploy/nginx.conf` (updating `server_name` and certificate paths) for TLS termination, gzip, and edge `limit_req_zone` protection.

## Environment Variables Reference

| Variable | Default | Description |
| --- | --- | --- |
| `HOST` | `127.0.0.1` | Bind host for `python run.py` |
| `PORT` | `8765` | Server listening port |
| `DATA_DIR` | repo root | Directory for `state.db` (SQLite WAL) and `config.json` |
| `PUBLIC_BASE_URL` | `""` | Canonical public URL (e.g., `https://keys.yourdomain.com`) |
| `TRUST_PROXY` | `0` | Set `1` behind Caddy/Nginx to honor `X-Forwarded-*` and `X-Real-IP` |
| `GOOGLE_CLIENT_ID` | `""` | Optional env override for Google OAuth Client ID |
| `GOOGLE_CLIENT_SECRET` | `""` | Optional env override for Google OAuth Client Secret |
| `DEFAULT_SA_PREFIX` | `gcp-auto-key` | Default service account ID prefix |
| `MAX_CONCURRENT_JOBS` | `100` | ThreadPoolExecutor worker cap |
| `MAX_QUEUED_JOBS` | `500` | Queued job cap before `503 Service Unavailable` load shedding |
| `RATE_LIMIT_READ_RPM` | `180` | Per-IP read API requests per minute |
| `RATE_LIMIT_AUTH_RPM` | `30` | Per-IP auth/config requests per minute |
| `RATE_LIMIT_PROVISION_RPM` | `12` | Per-IP provisioning starts per minute |
