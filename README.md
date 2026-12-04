# BakarCipher ReconX

**Advanced Network Reconnaissance & Attack Surface Mapper**

Discover. Analyze. Map. Secure.

ReconX is a local-first workspace for authorized IPv4 reconnaissance. Register an approved target, run a bounded scan, then inspect the evidence in the asset inventory, service explorer, logical network map, and PDF reports. The workspace starts empty and its metrics come from stored scan observations.

## Features

- Target registration with authorization records and server-enforced IPv4 scope.
- Scan queue with phase events, cancellation, and persistent history.
- Asset inventory, TCP service and DNS observations, and comparisons between compatible scans.
- Logical subnet visualization, CSV inventory export, SVG topology export, and PDF reports.
- Account registration, email verification and recovery, session management, and administrator controls.

## Screenshots

![ReconX landing page](docs/screenshots/landing.png)

![ReconX overview before the first scan](docs/screenshots/overview.png)

![ReconX registration form](docs/screenshots/registration.png)

## Architecture

```mermaid
flowchart LR
  UI["React + Vite workspace"] --> API["FastAPI"]
  API --> DB["SQLAlchemy / SQLite"]
  API --> Queue["Persistent scan queue"]
  Queue --> Worker["Single background worker"]
  Worker --> Scope["Validate and pin IPv4 scope"]
  Scope --> Nmap["Nmap discovery + TCP connect"]
  Scope --> DNS["dnspython queries"]
  Nmap --> Worker
  DNS --> Worker
  Worker --> DB
  DB --> PDF["ReportLab PDF"]
```

- React, TypeScript, Tailwind, shadcn/ui, Radix, Motion, Lucide, TanStack Query, React Router, and Zod power the interface.
- React Flow renders the subnet map. Recharts renders database-driven analytics.
- Vite proxies API requests during development. The frontend lives in `frontend/src` and the API, account handling, worker, and reporting code live in `backend/reconx`. Alembic migrations live in `backend/migrations`.
- FastAPI and Pydantic validate inputs. SQLAlchemy and Alembic manage the SQLite schema. To evaluate PostgreSQL, install the matching SQLAlchemy driver and set `RECONX_DATABASE_URL` before applying migrations. PostgreSQL deployment has its own validation requirements.
- The API and worker run in one process. The queue and observations survive restarts. A scan interrupted by an abrupt shutdown is marked failed on restart.

## Requirements

- Python 3.11 or later
- Node.js 22.12 or later and npm
- Nmap on PATH, or its executable specified by `RECONX_NMAP`
- Git if cloning or contributing

The Alembic upgrade in each setup sequence initializes the database before the API starts. SQLite creates `backend/reconx.sqlite3` by default. For an existing installation, follow [Upgrade an existing database](#upgrade-an-existing-database).

### Windows (PowerShell)

Install [Nmap for Windows](https://nmap.org/book/inst-windows.html) with Npcap, then open a new PowerShell window. From the repository root:

```powershell
python --version
node --version
npm.cmd --version
git --version
nmap --version

python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r backend/requirements-dev.txt
.\.venv\Scripts\python.exe -m alembic -c backend/alembic.ini upgrade head

```

Create an operator from the backend directory:

```powershell
Push-Location backend
$env:RECONX_USERNAME = Read-Host 'Operator username'
$env:RECONX_PASSWORD = [Net.NetworkCredential]::new('', (Read-Host 'Operator password' -AsSecureString)).Password
try { ..\.venv\Scripts\python.exe -m reconx.auth } finally { Remove-Item Env:RECONX_PASSWORD; Pop-Location }
```

Start the backend from the repository root:

```powershell
.\.venv\Scripts\python.exe -m uvicorn reconx.app:app --app-dir backend --host 127.0.0.1 --port 8800 --workers 1
```

In a second terminal:

```powershell
cd frontend
npm.cmd ci
npm.cmd run dev
```

Open [ReconX](http://127.0.0.1:5173), select **Launch ReconX**, and sign in with the operator you created. Usernames accept 3–64 letters, digits, periods, underscores, or hyphens. Passwords must contain 14–256 characters.

You can also register from [Create Account](http://127.0.0.1:5173/register). For email verification and recovery on a local development server, set these variables before starting the API:

```powershell
$env:RECONX_MAIL_MODE = 'local'
$env:RECONX_PUBLIC_URL = 'http://127.0.0.1:5173'
```

### Kali Linux

Install Python, venv, Nmap, Git, and a supported Node.js release. From the repository root:

```bash
sudo apt update
sudo apt install python3 python3-venv nmap git
node --version
npm --version
nmap --version

python3 -m venv .venv
.venv/bin/python -m pip install -r backend/requirements-dev.txt
.venv/bin/python -m alembic -c backend/alembic.ini upgrade head
(
  cd backend
  read -r -p 'Operator username: ' RECONX_USERNAME
  read -r -s -p 'Operator password: ' RECONX_PASSWORD
  printf '\n'
  export RECONX_USERNAME RECONX_PASSWORD
  ../.venv/bin/python -m reconx.auth
)
.venv/bin/python -m uvicorn reconx.app:app --app-dir backend --host 127.0.0.1 --port 8800 --workers 1
```

In a second terminal, run `cd frontend && npm ci && npm run dev`. Open [ReconX](http://127.0.0.1:5173).

For the local development outbox on Kali, export `RECONX_MAIL_MODE=local` and `RECONX_PUBLIC_URL=http://127.0.0.1:5173` before starting the API.

### Serve the production build locally

Run `npm run build` from `frontend`, then restart the backend. FastAPI serves the built UI and API together at [ReconX on port 8800](http://127.0.0.1:8800). Use a single Uvicorn worker. For remote deployments, put the service behind authenticated network access and HTTPS, set `RECONX_SECURE_COOKIE=1`, and restrict scanner egress to the approved targets.

## Environment variables

| Variable | Purpose |
| --- | --- |
| `RECONX_USERNAME`, `RECONX_PASSWORD` | Used only by the initial-user command. Set them for that command and clear the password afterward. |
| `RECONX_SCOPES` | Comma-separated canonical IPv4 CIDRs controlled by the operator running the server. Defaults to loopback and RFC 1918 networks. Set `127.0.0.1/32` for a loopback-only lab. |
| `RECONX_NMAP` | Full path to Nmap if it is outside PATH. |
| `RECONX_DATABASE_URL` | SQLAlchemy URL. Defaults to `backend/reconx.sqlite3`. Use the same value for migrations, user setup, and serving. |
| `RECONX_SECURE_COOKIE` | Set to `1` when the browser connects over HTTPS. Defaults to local HTTP mode. |
| `RECONX_PUBLIC_URL` | Browser origin used to build account links. Defaults to `http://127.0.0.1:8800`. Use the Vite origin for development and the HTTPS origin for remote deployment. |
| `RECONX_MAIL_MODE` | `disabled` (default), `local` for the development outbox, or `smtp` for real delivery. Local mode requires a loopback public URL. |
| `RECONX_MAIL_DIR` | Override the private development outbox path. |
| `RECONX_SMTP_HOST`, `RECONX_SMTP_FROM` | SMTP server and sender address. Required for SMTP mode. |
| `RECONX_SMTP_PORT`, `RECONX_SMTP_SSL` | Defaults to STARTTLS on port 587. Set SSL to `1` for implicit TLS, which defaults to port 465. |
| `RECONX_SMTP_USERNAME`, `RECONX_SMTP_PASSWORD` | Optional SMTP credentials supplied by the server operator. |
| `RECONX_API_PORT` | Backend proxy port for Vite. Defaults to `8800`. |
| `RECONX_TEST_PYTHON` | Optional absolute Python path for Playwright's isolated backend. |
| `RECONX_BROWSER_CHANNEL` | Optional Playwright channel, such as `msedge` for an installed Microsoft Edge. |

## Accounts and security

1. Register at `/register`, then sign in at `/login` with your username or email address. A successful sign-in opens `/dashboard` or returns to the protected workspace page you requested.
2. Open your verification message and select **Verify email address**. New registrations can sign in and manage their profile immediately. Scanning becomes available once the email is verified and the target falls within approved scope. Verification links expire after 24 hours. You can resend a link from **Profile**.
3. Use `/forgot-password` for recovery. The request gives the same response for registered and unregistered addresses. Reset links expire after 30 minutes. A successful reset revokes all sessions for that account.
4. Visit `/settings/profile` to edit your name or username or request a verified email change. Visit `/settings/security` to change your password, review recent activity, and revoke individual sessions or sign out everywhere.

New and updated passwords use Argon2id. Use 14 or more characters with three character types, or a passphrase of at least 20 characters and three words. Existing accounts retain their usernames and scan history. A successful sign-in upgrades an existing scrypt hash to Argon2id. Trusted local accounts created by the CLI, including accounts from before registration was added, can scan under the configured policy while their email field is empty.

Cookies are HttpOnly with SameSite Strict and use Secure in HTTPS deployments. Regular sessions expire after 8 hours. **Remember me** keeps the session for up to 30 days. Account links and session credentials are stored as digests. State-changing API calls require the same-origin request header. Scan submissions are rate-limited per operator in addition to the instance-wide worker and queue limits.

### Email delivery

Use SMTP over TLS for shared deployments. Set the mail variables on the API server and set `RECONX_PUBLIC_URL` to your application’s HTTPS origin. When SMTP delivery is unavailable, verification displays an unavailable status and can be retried after configuration.

Example server environment with placeholder values for STARTTLS on port 587. Set `RECONX_SMTP_USERNAME` and `RECONX_SMTP_PASSWORD` through your private server environment if authentication is required.

```dotenv
RECONX_PUBLIC_URL=https://reconx.example.com
RECONX_SECURE_COOKIE=1
RECONX_MAIL_MODE=smtp
RECONX_SMTP_HOST=smtp.example.com
RECONX_SMTP_PORT=587
RECONX_SMTP_FROM=reconx@example.com
```

In local mode the API writes message files to the server operator’s private outbox, at `%LOCALAPPDATA%\ReconX\outbox` on Windows or `${XDG_STATE_HOME:-~/.local/state}/reconx/outbox` on Kali. Open the appropriate message file on the server and paste its link into the browser. Treat the files as credentials and keep the directory readable only by the operator. Local mode is for a single trusted development machine. Password recovery and verification links are carried in URL fragments and submitted through the browser over the same-origin API.

### Demo account setup

1. Start a loopback-only development instance with a fresh SQLite database. If you already use the default database, set `RECONX_DATABASE_URL` to a separate private database before running migrations or starting the API.
2. Enable the local mail mode described above. Open `/register` and create a disposable **USER** account with an address you control and a unique password generated for this demo.
3. Use the verification link from the private outbox, then sign in at `/login`. The empty workspace and account settings can be demonstrated without running a scan.

Keep demo credentials, account emails, mail outbox files, environment files, and SQLite databases and their sidecar files out of version control and public screenshots.

### Administrator setup

New registrations always receive the **USER** role. Users manage their own targets, scans, assets, findings, reports, and account settings. **ADMIN** adds access to `/admin/users`, where administrators can search accounts, suspend or reactivate users, review authentication events, and manage registration and scanning policy. Admin privileges leave other operators’ scan data isolated. The server’s `RECONX_SCOPES` remains the ceiling for approved scanning scopes.

After applying migrations, create a first administrator from `backend` using the same environment variables as the operator setup command:

```powershell
..\.venv\Scripts\python.exe -m reconx.auth --admin
```

On Kali use `../.venv/bin/python -m reconx.auth --admin`. To promote an existing active account, set `RECONX_USERNAME` to its exact username and run the corresponding command with `--promote` in place of `--admin`. This operation is available to the trusted server operator through the CLI.

### Upgrade an existing database

Back up the SQLite database, stop the existing instance, install the updated requirements, then run the Alembic upgrade from the repository root before restarting the API:

```powershell
.\.venv\Scripts\python.exe -m pip install -r backend/requirements.txt
.\.venv\Scripts\python.exe -m alembic -c backend/alembic.ini upgrade head
```

On Kali use `.venv/bin/python` in place of the Windows executable. The migration preserves account IDs, sessions, and scan records.

## Run an authorized assessment

1. In **Targets**, register an IPv4 address, private CIDR, or approved fully qualified hostname. Record who authorized the assessment and confirm permission.
2. In **Reconnaissance**, select the target and profile. Review the pinned scope. For a lab on this machine, register `127.0.0.1` and scan only a listener you control.
3. Open **Scan Manager** for the queue, elapsed time, phase events, and cancellation. Progress remains indeterminate between recorded phases.
4. Open **Overview** for discovery trends and service, port, and severity distributions. **Attack Surface** compares compatible observations across repeated scans.
5. Use **Asset Inventory** for search, filters, CSV export, and scan history. **Port & Service Explorer** distinguishes probe identifications from port-based labels.
6. In **Network Topology**, search or filter hosts, use the zoom and fit controls, and open individual host evidence. Export the current logical layout as SVG.
7. In **Reports**, select a completed assessment and one of six report formats. Scan Comparison requires an earlier completed network scan for the same target and pinned scope. Download the PDF from the report library.

| Scan profile | Activity |
| --- | --- |
| Quick Discovery | TCP-based host discovery. |
| Standard Recon | Discovery, then bounded common or custom TCP ports on observed hosts. Optional service identification. |
| Deep Inventory | Discovery, then a broader TCP set or a custom selection with service probes. |
| DNS Intelligence | A, AAAA, MX, NS, TXT, and CNAME for a registered hostname, plus up to 32 PTR lookups within the pinned IPv4 scope. |

The worker permits up to 256 IPv4 addresses per target and 256 selected TCP ports. One scan runs at a time and up to eight wait in the queue. Each Nmap invocation has a four-minute deadline and per-host time limits. The worker re-resolves approved hostnames and rejects A records outside the registered and configured scope. DNS records are evidence and do not expand probe destinations. Scan records, reports, and audit events are separated by operator account.

## Evidence and limitations

- TCP connect discovery can miss hosts behind filtering. Host type, MAC, vendor, OS, product, and version depend on the observations available. Unavailable values are displayed as such.
- Nmap can summarize many closed or filtered ports in its XML. The explorer lists individually reported port states, and comparisons report what was or was no longer observed under shared coverage.
- Service reachability is evidence of exposure. The current rules assign informational severity to listeners, low severity to common management or data port exposure, and medium severity to certain probe-identified legacy protocols. Higher severity and confirmed vulnerabilities require independent evidence.
- The subnet map groups observed addresses by /24 prefix. It does not infer network links, routes, or physical segments.
- Keep each instance behind trusted access. External identity providers, MFA, multiple worker processes, and verified physical topology ingestion are future improvements.

## Test and troubleshoot

Run the backend suite from `backend` with `../.venv/bin/python -m pytest -q` on Linux or `..\.venv\Scripts\python.exe -m pytest -q` on Windows. Run the frontend commands from `frontend`:

```bash
npm ci
npm test
npx playwright install chromium
npm run test:e2e
npm run build
```

Playwright starts an isolated backend on port 18080 and Vite on port 15173. Pytest and Playwright use an explicit Nmap XML fixture. Set `RECONX_SCREENSHOTS=1` for the browser suite to regenerate the landing and overview images.

The account tests cover registration, duplicate rejection, password hashing, email verification, recovery, session revocation, role enforcement, scan policy, and migration of existing data. They use isolated databases and a private local outbox.

To verify real Nmap from the `backend` directory, run `../.venv/bin/python -m tests.live_loopback` on Linux or `..\.venv\Scripts\python.exe -m tests.live_loopback` on Windows. The smoke test creates its own HTTP listener on `127.0.0.1`, scans its single TCP port, and generates a report in an isolated database.

| Symptom | Check |
| --- | --- |
| API fails at startup with missing tables | Run the Alembic upgrade against the configured database. |
| Frontend reports an API connection error | Confirm the backend is listening on loopback and the Vite proxy port matches. |
| Scanner executable unavailable | Run `nmap --version` and set `RECONX_NMAP` to the full executable path if needed. |
| Windows scans fail to start | Verify Nmap and Npcap installation, then check the scan events. |
| Scope rejected | Verify the configured CIDR and the target’s current A records against the documented authorization. |
| Scan disabled after registration | Verify the account email and check the instance scanning policy. |
| Account email unavailable | Check the configured mail mode, public URL, SMTP settings, or private outbox permissions. |
| Verification or reset link expired | Request a fresh link. A newer link supersedes the previous link of the same type. |
| Report creation disabled | Wait for a scan to complete and select it. Comparison reports require a compatible earlier scan. |

## Developer

**Created by [BakarCipher](https://www.linkedin.com/in/bakarcipher/)**

