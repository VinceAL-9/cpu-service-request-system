# CPU Centralized Service Request and Task Monitoring System

Internal service request and task monitoring system for **Central Philippine University (CPU)** — **VPA / Unit Director / Facilities Management Services (SRS v3.1)**.

---

## Tech Stack

- **Language:** Python 3.13+ (`.python-version`: `3.13`)
- **Framework:** Django 6.1+
- **Timezone Standard:** `Asia/Manila` (`UTC+08:00`, `USE_TZ = True`, `NFR-019`)
- **Frontend Styling:** Tailwind CSS v4 via `django-tailwind-cli` (pinned standalone Tailwind CLI `4.3.5`, zero Node.js/npm required)
- **Interactivity:** HTMX (`django-htmx` + vendored `htmx.min.js` `2.0.4`) and Alpine.js (vendored `alpine.min.js` `3.14.9`, `alpine-collapse.min.js`, `alpine-focus.min.js`)
- **Typography & Assets:** Self-hosted `Plus Jakarta Sans` font and CPU seal assets served via Django staticfiles (`{% asset %}` cache-busting tag; zero external runtime CDNs)
- **Database:** Neon PostgreSQL (`psycopg[binary]`, `dj-database-url`) with local SQLite fallback for tests and `manage.py preview`
- **Configuration:** `python-dotenv`
- **Package Manager:** `uv`

---

## Repository Structure

```text
cpu-service-request-system/
├── assets/
│   └── css/input.css       # Tailwind v4 source (@source globs across all 6 apps + static/js, CPU @theme tokens)
├── config/                 # Django project configuration
│   ├── settings.py         # Neon PostgreSQL, Asia/Manila TZ, INSTALLED_APPS, Tailwind CLI, RBAC & security settings
│   ├── urls.py             # Root URL routing mounting core, vpa, director, unit, requester, crew
│   ├── asgi.py
│   └── wsgi.py
├── core/                   # Shared domain foundation (11-entity v3.1 models, auth/RBAC, triage, approvals, audit, UI)
│   ├── management/commands/
│   │   ├── preview.py                    # Local SQLite sample-data preview server command
│   │   ├── prune_read_notifications.py   # 1-year RA 10173 read-notification retention pruning (AS-12, NFR-016)
│   │   └── seed_initial_accounts.py      # Idempotent seed command for Offices, Buildings, Units, VPA & Director
│   ├── migrations/         # Database migrations (0001_initial .. 0003_alter_unit_supervisor)
│   ├── templatetags/ui.py  # Shared UI template tags (manila_dt, manila_audit_dt, manila_input, {% asset %})
│   ├── templates/core/     # Shared auth shell (base.html), app shell (app_base.html), partials/
│   ├── approvals.py        # Shared zero-PII IF-011 monitoring, requester approvals, escalations & priority overrides
│   ├── audit.py            # Transactional AuditLogEntry helpers with UTC+08:00 timestamps (FR-075)
│   ├── auth.py             # Dynamic salted passcode auth, 5s per-account cooldown, RBAC, and self-service rotation
│   ├── middleware.py       # UserAccountSessionMiddleware + django_htmx.middleware.HtmxMiddleware
│   ├── models.py           # 11-entity SRS v3.1 data schema
│   ├── notifications.py    # Completion notifications with 3x 60s retries and 365-day read pruning (FR-019, NFR-016)
│   ├── preview.py          # Sample preview data & one-click role switcher helpers
│   ├── responses.py        # Shared HTTP response & is_htmx() dual-mode helpers
│   ├── routing.py          # SR-YYYY-NNNNN generator and Unit Director Phase 3 triage queueing (FR-059)
│   ├── storage.py          # Pure-stdlib PNG/JPEG validator & signed Cloudinary photo upload helper (FR-016, NFR-003)
│   ├── triage.py           # 17 standard categories, request types, and working-day SLA deadline engine (FR-076)
│   ├── forms.py            # Shared LoginForm & PasscodeChangeForm
│   ├── views.py            # Shared home/login/logout/passcode/healthz & deletion-block views
│   ├── urls.py             # Shared routes ("/", "/healthz/", "/login/", "/logout/", "/account/passcode/")
│   └── tests.py            # Schema, RBAC, audit, timezone, performance (5k), responsive, healthz & RA 10173 tests
├── vpa/                    # VPA user-class application (IF-011, "/vpa/")
│   ├── forms.py            # VPALoginForm, requester/escalation decisions, VPA override & unit CRUD forms
│   ├── services.py         # VPA auth, zero-PII unit performance monitoring, override & unit governance
│   ├── templates/vpa/      # Dashboard, approvals, unit_register, unit_edit, unit_view, and HTMX partials/
│   ├── views.py            # Dual-mode HTMX views + OOB tally/toast updates
│   ├── urls.py
│   └── tests.py
├── director/               # Unit Director user-class application (IF-011, "/director/")
│   ├── forms.py            # DirectorLoginForm, Phase3TriageForm, escalation & approval forms
│   ├── services.py         # Director auth, Phase 3 triage routing, Other Units log, VPA escalation & zero-crew-PII monitoring
│   ├── templates/director/ # Monitoring dashboard, unit_view, triage_queue, other_units, approvals & HTMX partials/
│   ├── views.py            # Dual-mode HTMX Phase 3 triage, escalation, approvals & monitoring views
│   ├── urls.py
│   └── tests.py
├── unit/                   # Unit Secretary/Supervisor user-class application (IF-013, "/unit/")
│   ├── forms.py            # Unit login, simplified task conversion/edit, escalation, assignment, tracking & phone forms
│   ├── services.py         # Unit-scoped task operations, discretionary crew pull-out & Phase 4 duration/delay tracking
│   ├── templates/unit/     # Dashboard, task forms, Phase 4 tracking, and HTMX partials/
│   ├── views.py            # Dual-mode HTMX task transitions & assignment refreshes
│   ├── urls.py
│   └── tests.py
├── requester/              # Requester user-class application (IF-012, "/requester/")
│   ├── forms.py            # Split-name registration (RA 10173 consent), intake (optional photo) & 1-5 star confirm forms
│   ├── services.py         # Request submission to Director triage, status tracking, 5-star confirmation & rework denial
│   ├── templates/requester/# Dashboard, request_create, request_detail, auth & HTMX partials/
│   ├── views.py            # Dual-mode HTMX status filtering, detail & 5-star confirmation views
│   ├── urls.py
│   └── tests.py
├── crew/                   # Crew Roster & FMS Public Task Display ("/crew/", IF-013 / IF-014)
│   ├── forms.py            # CrewFilterForm & split-name CrewMemberForm (On Leave / Available)
│   ├── services.py         # Unit-scoped crew roster CRUD & working-day public task monitor services
│   ├── templates/crew/     # Roster, detail, form, task_display, and HTMX partials/
│   ├── views.py            # Dual-mode HTMX roster, On Leave toggle, CRUD & token-scoped public task display
│   ├── urls.py
│   └── tests.py
├── static/                 # Collected static assets (source CSS stays outside STATICFILES_DIRS)
│   ├── css/app.css         # Compiled & minified Tailwind v4 production stylesheet
│   ├── fonts/              # Self-hosted Plus Jakarta Sans woff2 fonts
│   ├── img/                # CPU seal assets
│   └── js/
│       ├── task-display.js # Alpine.data("taskDisplay") kiosk filter, localStorage offline cache & 5s auto-resync
│       └── vendor/         # Vendored htmx.min.js, alpine.min.js, alpine-collapse.min.js, alpine-focus.min.js
├── manage.py
├── pyproject.toml
└── uv.lock
```

---

## Developer Onboarding & Setup

### 1. Clone and Sync Dependencies

```powershell
git clone <URL>
cd cpu-service-request-system
git checkout -b <branch>
git pull origin <branch>
git branch --set-upstream-to=origin/<branch> <branch>

uv sync
```

### 2. Configure Environment Variables

Create a `.env` file in the repository root (`BASE_DIR / ".env"`). **Never commit `.env` or secret connection strings.**

Environment keys:

- `DATABASE_URL` — Pooled Neon PostgreSQL connection string (`postgresql://...`), used for normal runtime with `conn_max_age=600`, `conn_health_checks=True`, and `ssl_require=True`. When `DATABASE_URL` is unset, `config/settings.py` falls back to local `db.sqlite3`.
- `DIRECT_URL` — Direct (non-pooled) Neon PostgreSQL connection string used for `manage.py migrate` outside PgBouncer. (`manage.py test` runs against isolated in-memory SQLite `:memory:`.)
- `FMS_DISPLAY_SIGNING_KEY` — Private random key used to sign permanent, unit-scoped public task-display links (`/crew/display/<token>/`, `IF-014`). Generate one with `uv run python -c "import secrets; print(secrets.token_urlsafe(48))"`.
- `CLOUDINARY_URL` *(optional)* — Standard `cloudinary://<api_key>:<api_secret>@<cloud_name>` credential (`IF-010`) used by `core/storage.py` to upload validated `JPG`/`PNG` (`<= 5 MB`) request photos (`FR-016`, `NFR-003`).

### 3. Verify Database, Apply Migrations & Seed Initial Records

```powershell
uv run python manage.py check --database default
uv run python manage.py migrate
uv run python manage.py seed_initial_accounts
```

### 4. Frontend Build & Assets (Tailwind CSS v4 + HTMX + Alpine.js)

```powershell
uv run python manage.py tailwind build
uv run python manage.py collectstatic --noinput
```

- `assets/css/input.css` scans `core/templates`, `requester/templates`, `unit/templates`, `vpa/templates`, `director/templates`, `crew/templates`, and `static/js`, compiling to `static/css/app.css` with zero external runtime CDNs (`NFR-007`).

---

## Render Deployment & Weekday Operational Availability (`NFR-013`)

- **Health-Check Endpoint (`GET /healthz/`):**
  - Configured as the Render HTTP health-check path (`/healthz/`).
  - Executes a lightweight `SELECT 1` database readiness probe against the pooled Neon PostgreSQL connection (`conn_max_age=600`, `conn_health_checks=True`, `ssl_require=True`).
  - Returns never-cached HTTP `200` `{"status": "ok"}` when healthy and HTTP `503` `{"status": "unavailable"}` during database outages without exposing connection metadata or tracebacks.
- **Operational Availability Window (`NFR-013`, `CON-12`):**
  - Target service availability is **>= 99.0%** (target `>= 99.5%`) during campus weekday operating hours: **Monday–Friday, 07:30–17:00 `Asia/Manila` (`UTC+08:00`)**.
  - Per `CON-12`, weekend overtime availability commitments are outside system scope.

---

## Authentication, Passcode Security & RA 10173 Data Privacy (`NFR-014`, `NFR-016`, `NFR-017`, `NFR-018`)

- **Unified Dynamic Salted Passcodes (`NFR-014`, `FR-082`):**
  - Across all four authenticated roles (`VPA`, `Unit Director`, `Unit Secretary or Supervisor`, and `Requester`), passcodes must be `8..128` characters and include at least **one letter**, **one digit**, and **one symbol**.
  - All passcodes are salted and hashed via `core.auth.hash_passcode` (`django.contrib.auth.hashers.make_password`); plaintext passcodes are never stored or logged.
  - Authenticated users can rotate their passcode at `/account/passcode/` with session cycle protection and atomic audit logging.
- **Unified Login Cooldown (`NFR-017`):**
  - Every failed login attempt across `/login/`, `/vpa/login/`, `/director/login/`, `/unit/login/`, and `/requester/login/` enforces a 5-second per-account cooldown returning HTTP `429` with `Retry-After` and an audit entry.
- **RA 10173 Data Minimization & Immutability (`NFR-016`, `FR-041`):**
  - VPA Unit Performance View (`/vpa/units/<id>/`, `FR-051`) exposes **0** requester/caller PII and **0** crew PII.
  - Unit Director Monitoring Dashboard (`/director/`, `/director/units/<id>/`, `FR-080`) exposes **0** crew PII, and Phase 3 Triage (`/director/triage/`, `FR-076`) queries only operational routing fields.
  - Hiding `DECLINED` requests and `DISCARDED` tasks on `/unit/` (`IF-013`, `FR-062`, `BR-32`) is strictly a UI query filter; 100% of `ServiceRequest` and `AuditLogEntry` records remain immutable (`on_delete=models.PROTECT` + database delete-prevention trigger).
  - Read notifications older than 365 days are pruned via `uv run python manage.py prune_read_notifications` (`AS-12`).

---

## Data Schema Overview (`core/models.py` — SRS v3.1)

| Model | Table | Purpose |
| :--- | :--- | :--- |
| `Office` | `office` | Requesting university offices/departments |
| `Building` | `building` | Campus buildings with optional plumbing area (`A`, `B`, `None`) |
| `UserAccount` | `user_account` | Standalone accounts (`VPA`, `Unit Director`, `Unit Secretary or Supervisor`, `Requester`) with split `given_name`/`family_name` and RA 10173 `privacy_consent_at` |
| `Unit` | `unit` | Service units (`Under Unit Director` active in V1, or `Other Units` logged/routed outside V1 scope) |
| `CrewMember` | `crew_member` | Unit-scoped maintenance personnel (`given_name`, `family_name`, `maintenance_level` `1..4`, `Available` / `Occupied` / `On Leave`) |
| `ServiceRequest` | `service_request` | Immutable web/phone service requests (`SR-YYYY-NNNNN`) with Phase 3 triage category, request type, layered SLA priority & `target_completion_at` |
| `RequestPhoto` | `request_photo` | Optional supporting photo metadata (`JPG`/`PNG`, `1..5120` KB, Cloudinary HTTPS URL) |
| `Task` | `task` | `1:1` task with layered SLA priority (`Red`/`Orange`/`Yellow`/`Blue`), `UTC+08:00` datetimes, `actual_duration_days`, `delay_days` & mandatory `1..5` star rating |
| `TaskAssignment` | `task_assignment` | Links tasks to assigned/released `CrewMember` records with mandatory pull-out `release_reason` |
| `AuditLogEntry` | `audit_log_entry` | Transactional, immutable audit trail formatted in `Asia/Manila` (`UTC+08:00`) |
| `Notification` | `notification` | In-app notifications (`<= 200` chars) with 3× 60s completion retries and 1-year read retention |

### Database Check Constraints & Composite Indexes

- **Check Constraints:**
  - `crew_maintenance_level_range`: `maintenance_level` in `1..4`
  - `request_photo_size_kb_range`: `file_size_kb` in `1..5120`
  - `task_priority_rank_range`: `priority_rank` in `1..4` (`Red=4`, `Orange=3`, `Yellow=2`, `Blue=1`)
  - `task_planned_end_after_start`: `planned_end >= planned_start`
  - `task_satisfaction_rating_range`: `satisfaction_rating IS NULL OR satisfaction_rating IN (1..5)`
- **Composite Indexes (`NFR-012` — `<= 3.0s` p95 at 5,000 records):**
  - `idx_sr_unit_status_sub` on `ServiceRequest(unit, status, -submitted_at)`
  - `idx_sr_status_triaged` on `ServiceRequest(status, -triaged_at)`
  - `idx_sr_requester_submitted` on `ServiceRequest(requester, -submitted_at)`
  - `idx_task_status_prio_start` on `Task(status, -priority_rank, planned_start)`

---

## Common Commands

| Command | Description |
| :--- | :--- |
| `uv run python manage.py check` | Run Django system checks |
| `uv run python manage.py tailwind build` | Compile and minify `assets/css/input.css` into `static/css/app.css` |
| `uv run python manage.py collectstatic --noinput` | Collect static assets into gitignored `staticfiles/` |
| `uv run python manage.py seed_initial_accounts` | Seed initial CPU offices, buildings, units, VPA, and Unit Director |
| `uv run python manage.py prune_read_notifications` | Delete read notifications older than 365 days (`AS-12`, `NFR-016`) |
| `uv run python manage.py preview` | Start local SQLite preview server with sample data (`DATABASE_URL` unset) |
| `uv run python manage.py migrate` | Apply migrations to the configured database |
| `uv run python manage.py test` | Run the complete test suite (isolated in-memory SQLite `:memory:`) |
