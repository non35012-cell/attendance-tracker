# CampusTrack — University Attendance

CampusTrack is a single-origin, mobile-friendly attendance system. Students authenticate and record server-timestamped check-in/check-out events; administrators manage student accounts, review attendance, export CSV, and make reasoned corrections with an audit trail.

## What is included

- React + TypeScript + Vite + Tailwind + React Router frontend, served as a static SPA.
- Go REST API (Chi, pgx, structured `slog` logging), PostgreSQL 17, versioned SQL migrations.
- Argon2id password hashes; short-lived signed JWTs in `HttpOnly`, `SameSite=Strict` cookies; separate CSRF cookie/header validation; logout and role checks.
- Login throttling (10 failed/recent attempts per client IP per 15 minutes).
- Database-enforced one-active-session-per-student rule; server-side UTC timestamps; Almaty-local reporting; attendance corrections audited transactionally.
- Nginx IP/CIDR enforcement for the sign-in page and static assets, plus backend enforcement for every API route (health checks excluded). Forwarded addresses are trusted only from configured proxy IPs.
- Docker Compose, persistent PostgreSQL volume, health checks, Nginx reverse proxy with automatic Let's Encrypt HTTPS issuance/renewal, and a compressed database backup script.
- Student and administrator dashboards; student history/statistics; searchable student management; CSV exports for student records, attendance, and the audit trail.
- Public student sign-up with CSRF protection and per-client rate limiting. The server always assigns the `student` role; administrator accounts can only be bootstrapped or created through existing privileged flows.

Students can create their own accounts from the **Register** link on the sign-in page. New accounts are active immediately; student names and group names are self-reported and are not independently verified. Administrators can still create accounts and manage student records.

## Prerequisites (macOS)

Install Docker Desktop and start it:

```sh
brew install --cask docker
open -a Docker
```

For the optional host-based development workflow, also install Go 1.24+ and Node.js 22+:

```sh
brew install go node
```

## Start the full stack

From Terminal:

```sh
cd /Users/azamat/Desktop/Attendance_Tracker
cp .env.example .env
open -e .env
```

In `.env`, set a unique PostgreSQL password, a random `JWT_SECRET` of at least 32 characters, and a strong temporary bootstrap admin password. For example, generate secrets in Terminal with:

```sh
openssl rand -hex 32
```

Use the generated value for `JWT_SECRET` and a separate value for `POSTGRES_PASSWORD`. The example configuration is for local development only and must not be used in production. Then start the system:

```sh
docker compose up --build
```

Open [http://localhost](http://localhost). The UI and API share one origin; PostgreSQL is reachable from the Mac only on `127.0.0.1:5433`, not on a public interface. The initial admin is created on first startup when all three bootstrap values are set in `.env`:

```text
BOOTSTRAP_ADMIN_USERNAME
BOOTSTRAP_ADMIN_PASSWORD
BOOTSTRAP_ADMIN_FULL_NAME
```

Bootstrap is idempotent and never resets an existing account's password. Remove the bootstrap password from `.env` after the administrator has been created. Migrations run automatically before the API starts. PostgreSQL data survives container restarts in the `postgres_data` Docker volume.

To stop the stack, use `Ctrl-C`, or in another Terminal:

```sh
docker compose down
```

Do not use `docker compose down -v` unless you intend to delete the database volume.

## Local frontend/backend development (optional)

The database can remain in Compose while the API and Vite are run on the Mac. First configure `.env` as above, then:

```sh
docker compose up -d db
cd backend
APP_ENV=development \
DATABASE_URL='postgres://attendance_app:YOUR_URL_SAFE_DB_PASSWORD@127.0.0.1:5433/attendance?sslmode=disable' \
JWT_SECRET='replace-with-a-random-secret-at-least-32-characters' \
NETWORK_RESTRICTION_ENABLED=false \
BOOTSTRAP_ADMIN_USERNAME=admin \
BOOTSTRAP_ADMIN_PASSWORD='replace-with-a-strong-password' \
BOOTSTRAP_ADMIN_FULL_NAME='Campus Administrator' \
go run ./cmd/api
```

In another Terminal:

```sh
cd /Users/azamat/Desktop/Attendance_Tracker/frontend
npm ci
npm run dev
```

Visit [http://localhost:5173](http://localhost:5173). Vite proxies `/api` to the local API at port 8080. Replace the illustrative database password above with the value configured in `.env`; keep the password URL-safe or percent-encode reserved characters.

## API and account operations

All API routes are under `/api/v1`:

- `POST /auth/login`, `POST /auth/logout`, `GET /auth/me`
- `GET /auth/csrf`, `POST /auth/register` (creates student accounts only)
- `GET /student/dashboard`, `/student/attendance`, `/student/statistics`
- `POST /student/attendance/check-in`, `/student/attendance/check-out`
- `GET /admin/dashboard`, `/admin/students`, `/admin/students/export`, `/admin/attendance`
- `POST /admin/students`, `GET/PUT /admin/students/{id}`
- `PATCH /admin/students/{id}/deactivate`, `POST /admin/students/{id}/reset-password`
- `PATCH /admin/attendance/{id}`, `GET /admin/reports/export`, `/admin/audit-logs`, `/admin/audit-logs/export`

Administrators can download CSV files from the **Students**, **Attendance**, and **Audit trail** pages. Student exports include all students matching the current search/group filters (not only the visible page); attendance exports include every session matching the selected filters; audit exports include the complete audit history. CSV files open in Excel and do not contain password hashes or credentials.

The API rejects unknown JSON fields and oversized requests. Attendance corrections require a non-empty reason. The database prevents overlapping active sessions for the same student, including under concurrent requests. Completed durations are derived from UTC timestamps; open sessions are shown as incomplete and are not included in completed daily/weekly/monthly totals. The student clock display is anchored to the API's server timestamp.

To add another student, sign in as an administrator and use **Students → Create a student**. Passwords must be at least 12 characters. Temporary passwords should be delivered through an appropriate private channel.
Deactivation is blocked while the student has an active session; check the student out or resolve the incomplete session first.

## Network restriction and reverse proxies

The sign-in page, static assets, and all application APIs—including login, registration, dashboards, and attendance—are blocked unless the request comes from an allowlisted IP. Production defaults to `APP_ENV=production` and network restriction enabled; the API refuses to start if restriction is disabled or if the allowlist is empty/invalid. Nginx uses the same `UNIVERSITY_ALLOWED_IPS` setting to protect pages and assets. Configure approved IPs/CIDRs in `.env` (separate multiple entries with spaces; commas are also accepted):

```dotenv
APP_ENV=production
NETWORK_RESTRICTION_ENABLED=true
UNIVERSITY_ALLOWED_IPS=192.0.2.10/32 192.0.2.11/32
TRUSTED_PROXIES=172.28.0.10/32
```

The addresses above are documentation-only examples. For access limited to designated classroom computers, reserve a stable LAN IP for each PC (preferably with DHCP reservations) and list each as a `/32`. **Do not use the campus-wide egress IP `91.246.89.218` for this policy** unless it belongs exclusively to one allowed computer; a shared egress IP would allow every device behind that gateway.

The allowlist must contain the source IPs the server actually sees. Ask university IT whether traffic from these PCs reaches the server with individual private LAN addresses or is source-NATed to a shared address. If it is NATed, the application cannot distinguish individual PCs by IP; the network team must provide a non-NATed route or enforce the computer restriction at the firewall. Do not infer a subnet from a single device address.

Compose pins Nginx to `172.28.0.10`, the only proxy address trusted by the API by default. Nginx overwrites `X-Forwarded-For` with the connected client's address before proxying to the API. The optional Cloudflare Tunnel connector is pinned to `172.28.0.11`; Nginx trusts `CF-Connecting-IP` only from that connector so the allowlist still checks the visitor's actual IP. If you change the Docker subnet or proxy addresses, update the corresponding trusted proxy configuration. Arbitrary forwarded headers from other sources are ignored. Rejected requests are logged.

A browser cannot reliably identify a phone's Wi-Fi SSID. This system checks the source IP, so a user on another network who tunnels through the university network could still appear to be on the allowlisted network. For stronger SSID-level enforcement, ask campus IT to restrict the server's firewall to the student Wi-Fi VLAN/subnet. VPNs, proxies, NAT, and shared credentials can weaken IP filtering. An off-campus server also needs a secure route and public DNS/firewall configuration; an IP allowlist alone does not make it reachable.

### Test from another computer

Nginx is the reverse proxy and Compose publishes ports 80 and 443 on the host. Only allowlisted source IPs can load the site or use its APIs. If the test computer is on the same LAN, open the deployment's DNS hostname; allowlist the source IP the server sees. If it is on another network, the university firewall/router must route inbound TCP 80/443 to the server, and the test computer must reach the public DNS name. Set `SITE_DOMAIN` to that real hostname. Nginx obtains and renews its certificate automatically; until a certificate is issued, the site is available over HTTP only to allowlisted IPs. Campus IT may block inbound connections; port publishing in Docker alone cannot change that.

Check the source IP Nginx actually sees with `docker compose logs -f proxy`; the client address appears at the start of each access-log line. The public IP reported by `curl -4 https://api.ipify.org` on the test PC may differ when the request goes directly over the campus LAN. PostgreSQL remains private and must not be port-forwarded.

### Stable URL with a named Cloudflare Tunnel

Use a named tunnel to keep the same public hostname across app rebuilds and restarts. You need a domain whose DNS is managed by Cloudflare. The tunnel makes an outbound connection, so router port forwarding is not required.

1. In Cloudflare Zero Trust, create a named tunnel and choose **Docker**. Copy its tunnel token into `.env` as `CLOUDFLARE_TUNNEL_TOKEN=...`. Keep the token secret; do not commit `.env`.
2. In the tunnel's public-hostname settings, add a hostname such as `attendance.example.edu` and route it to `http://proxy:80`.
3. Leave `SITE_DOMAIN` empty so Cloudflare handles public HTTPS and Nginx serves HTTP inside Docker. Keep `NETWORK_RESTRICTION_ENABLED=true` and configure `UNIVERSITY_ALLOWED_IPS` with the permitted visitor IPs.
4. Start the stack and tunnel:

```sh
docker compose --profile tunnel up --build -d
docker compose --profile tunnel logs -f tunnel
```

Open the hostname you configured, for example `https://attendance.example.edu`. Requests from IPs outside the allowlist receive 403. The tunnel container restarts automatically after Docker restarts; the app is reachable while the machine running Docker is online.

## QR code

The permanent QR code should point only to the public application URL (for example `https://attendance.example.edu/`). It carries no credentials and is not authentication. On macOS, install a local QR utility and generate a printable code:

```sh
brew install qrencode
qrencode -o campus-attendance-qr.png 'https://attendance.example.edu/'
```

Replace the URL with the address configured for the deployment. Scanning opens the normal sign-in/dashboard flow.

## Testing

Run backend unit tests and the frontend production type-check/build:

```sh
cd /Users/azamat/Desktop/Attendance_Tracker/backend
go test ./...
cd ../frontend
npm ci
npm run build
```

PostgreSQL integration tests are included and are skipped unless `TEST_DATABASE_URL` is set. Use a disposable test database (the suite applies migrations and creates/removes test accounts and sessions):

```sh
cd /Users/azamat/Desktop/Attendance_Tracker
docker compose up -d db
cd backend
TEST_DATABASE_URL='postgres://attendance_app:YOUR_URL_SAFE_DB_PASSWORD@127.0.0.1:5433/attendance_test?sslmode=disable' go test -race ./...
```

Create the test database first and use test-only credentials:

```sh
docker compose exec -T db sh -c 'createdb -U "$POSTGRES_USER" attendance_test'
```

The integration suite covers login failures/success, unauthenticated and cross-role access, check-in/out state transitions, duplicate and concurrent check-ins, multiple sessions, admin corrections, and audit creation. The unit suite covers Argon2id verification, duration/midnight arithmetic, IPv4/IPv6 CIDRs, and proxy-header trust. Always run integration tests against a dedicated test database, not production.

## Deployment on a 24/7 computer

1. Install Docker Engine/Compose on a supported Linux server; copy the project and create a private `.env` (`chmod 600 .env`). Do not copy development secrets.
   Enable Docker at boot with `sudo systemctl enable --now docker` on systemd-based Linux hosts.
2. Reserve a static LAN address for the server in the DHCP router, or configure a static address through the server OS network settings. Record the address, gateway, DNS servers, and interface; verify it does not conflict with the DHCP pool.
3. If the server is inside the university, allow traffic from the campus client address ranges actually observed at the server. If it is outside, configure university egress IPs and ensure there is a secure route to the server.
4. Set `APP_ENV=production`, `NETWORK_RESTRICTION_ENABLED=true`, the real `UNIVERSITY_ALLOWED_IPS`, `TRUSTED_PROXIES=172.28.0.10/32`, a strong random `JWT_SECRET`, unique database credentials, and `SITE_DOMAIN=attendance.example.edu`. `LETSENCRYPT_EMAIL` is optional but recommended for certificate expiry notices. Set `BOOTSTRAP_ADMIN_*` for the first start only.
5. Point DNS `A`/`AAAA` records to the server's reachable public address. Allow inbound TCP 80/443 at the host and upstream firewall/router; if behind NAT, forward those ports to the server. Nginx obtains and renews HTTPS certificates automatically when public DNS/reachability is correct. If access must remain LAN-only, use an institution-approved certificate/internal PKI instead of exposing the host publicly.
6. Start with `docker compose up --build -d`. Services use `restart: unless-stopped`; Docker itself must start at boot. PostgreSQL has no public binding (the optional host port is loopback-only), and application containers communicate over a private bridge.
7. Restrict host firewall ingress to SSH administration and the required web ports. For a Linux UFW server, a basic starting point is:

```sh
sudo ufw allow OpenSSH
sudo ufw allow 80/tcp
sudo ufw allow 443/tcp
sudo ufw enable
```

Apply the university's firewall policy and restrict management access further; do not open port 5432. Follow local IT policy before publishing any service.

For macOS, a DHCP reservation in the router is generally safer than hardcoding an address. The current Wi-Fi address can be inspected with `ipconfig getifaddr en0`; configure a reservation/static address in **System Settings → Network → Wi‑Fi → Details → TCP/IP**. Choose an address/gateway/DNS supplied by the network administrator, not an arbitrary address.

### Backup and restore

Create a compressed, consistent PostgreSQL dump (the script stores backups under the ignored `backups/` directory):

```sh
cd /path/to/Attendance_Tracker
chmod +x scripts/backup.sh
./scripts/backup.sh
```

Copy backups to an encrypted, access-controlled location and periodically test restoration. Restore into an empty database or after taking a fresh backup:

```sh
cd /path/to/Attendance_Tracker
set -o pipefail
gunzip -c backups/attendance-YYYYMMDDTHHMMSSZ.sql.gz | docker compose exec -T db sh -c 'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB"'
```

The dump omits ownership/ACLs so it restores as the configured application database owner. For point-in-time recovery or large deployments, configure PostgreSQL WAL archiving separately.

### Logs and health

```sh
docker compose ps
docker compose logs -f backend
docker compose logs -f proxy
curl -fsS http://localhost/healthz
```

The database, API, frontend, and proxy have health checks. The API emits JSON request/security logs to container stdout/stderr. Docker log rotation and retention should be configured on the host for long-running deployments.

## Troubleshooting

- **API stays unhealthy / database connection error:** check `docker compose logs db backend`, confirm `.env` values and database health with `docker compose ps`.
- **No initial admin:** set all three `BOOTSTRAP_ADMIN_*` values and restart the API (`docker compose up -d backend`). Existing usernames are not overwritten.
- **403 from a page or API request:** verify `UNIVERSITY_ALLOWED_IPS` contains the exact client IP observed by Nginx. Requests from other IPs are intentionally blocked.
- **HTTPS certificate not issued:** verify `SITE_DOMAIN` resolves to the server's reachable public address, inbound TCP 80 is routed to it, and check `docker compose logs -f proxy`. Nginx retries issuance daily. An email is optional; without one, expiry notifications are unavailable.
- **Port already in use:** set `HTTP_PORT`, `HTTPS_PORT`, or `DB_PORT` in `.env`; public HTTPS requires the chosen host ports to match the routing/firewall setup.
- **Lost local database:** the Docker volume is durable across ordinary restarts, not disk failure. Restore a tested backup.

# attendance-tracker
