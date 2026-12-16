# CPU Centralized Service Request and Task Monitoring System

Internal service request and task monitoring system for **Central Philippine University (CPU)** — **VPA / Facilities Management Services (V1)**.

---

## Tech Stack

- **Language:** Python 3.13+ (`.python-version`: `3.13`)
- **Framework:** Django 6.1+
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
│   └── css/input.css       # Tailwind v4 source (@source globs, CPU @theme tokens, base/component styles)
├── config/                 # Django project configuration
│   ├── settings.py         # Neon PostgreSQL, dotenv, INSTALLED_APPS, tailwind CLI, role & security settings
│   ├── urls.py             # Root URL routing mounting core, vpa, unit, requester, crew
│   ├── asgi.py
│   └── wsgi.py
├── core/                   # Shared domain foundation (models, auth/RBAC, middleware, shell UI)
│   ├── management/commands/preview.py  # Local SQLite sample-data preview server command
│   ├── migrations/         # Database migrations (0001_initial.py)
│   ├── templatetags/ui.py  # Shared UI template tags (initials, first_name, {% asset %}, {% preview_mode %})
│   ├── templates/core/     # Shared auth shell (base.html), app shell (app_base.html), partials/
│   ├── models.py           # 11-entity SRS data schema
│   ├── auth.py             # Shared session auth, Unit login cooldown, RBAC, and audit logging
│   ├── middleware.py       # UserAccountSessionMiddleware + django_htmx.middleware.HtmxMiddleware
│   ├── preview.py          # Sample preview data & one-click role switcher helpers
│   ├── responses.py        # Shared HTTP response & is_htmx() dual-mode helpers
│   ├── forms.py            # Shared LoginForm
│   ├── views.py            # Shared home/login/logout & preview views
│   ├── urls.py             # Shared routes ("/", "/login/", "/logout/", "/preview/...")
│   └── tests.py            # Schema, RBAC (TC-001), shell, and isolation tests
├── vpa/                    # VPA user-class application (IF-001, "/vpa/")
│   ├── forms.py            # VPALoginForm, approval & unit registration forms
│   ├── services.py         # VPA auth, oversight aggregations, and approval workflows
│   ├── templates/vpa/      # Dashboard, approvals, unit_register, unit_view, and HTMX partials/
│   ├── views.py            # Dual-mode HTMX views + OOB tally/toast updates
│   ├── urls.py
│   └── tests.py
├── unit/                   # Unit Secretary/Supervisor user-class application (IF-002, "/unit/")
│   ├── forms.py            # Unit login, task conversion, assignment, reschedule & phone forms
│   ├── services.py         # Unit-scoped task services & crew preemption
│   ├── templates/unit/     # Dashboard, task forms, and HTMX partials/
│   ├── views.py            # Dual-mode HTMX task transitions & assignment refreshes
│   ├── urls.py
│   └── tests.py
├── requester/              # Requester user-class application (IF-003, "/requester/")
│   ├── forms.py            # Requester portal forms
│   ├── services.py         # Request creation, tracking, and confirmation/denial services
│   ├── templates/requester/  # Dashboard, request_create, request_detail, auth & HTMX partials/
│   ├── views.py            # Dual-mode HTMX status filtering, detail & confirmation views
│   ├── urls.py
│   └── tests.py
├── crew/                   # Crew Roster & FMS Task Display ("/crew/", IF-004 / IF-005)
│   ├── forms.py            # CrewFilterForm & CrewMemberForm
│   ├── services.py         # Unit-scoped crew roster & working-day task monitor services
│   ├── templates/crew/     # Roster, detail, form, task_display, and HTMX partials/
│   ├── views.py            # Dual-mode HTMX roster, CRUD & token-scoped task display
│   ├── urls.py
│   └── tests.py
├── static/                 # Collected static assets (source CSS stays outside STATICFILES_DIRS)
│   ├── css/app.css         # Compiled & minified Tailwind v4 production stylesheet
│   ├── fonts/              # Self-hosted Plus Jakarta Sans woff2 fonts
│   ├── img/                # CPU seal assets
│   └── js/
│       ├── task-display.js # Alpine.data("taskDisplay") kiosk filter, localStorage & 5s sync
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

uv lock
uv sync
.venv/Scripts/activate
```

Optionally activate the virtual environment directly (or prefix commands with `uv run`):

```powershell
.venv\Scripts\Activate.ps1
```

### 2. Configure Environment Variables

Create a `.env` file in the repository root (`BASE_DIR / ".env"`). **Never commit `.env` or secret connection strings.**

Required keys:

- `DATABASE_URL` — Pooled Neon PostgreSQL connection string (`postgresql://...`), used for normal runtime with `conn_max_age=600`, `conn_health_checks=True`, and `ssl_require=True`. When `DATABASE_URL` is unset, `config/settings.py` falls back to local `db.sqlite3`.
- `DIRECT_URL` — Direct (non-pooled) Neon PostgreSQL connection string used for migrations and direct database maintenance outside PgBouncer. (`manage.py test` runs against isolated in-memory SQLite `:memory:` as configured in `config/settings.py`.)
- `FMS_DISPLAY_SIGNING_KEY` — A private random key used to sign permanent, unit-scoped public task-display links. Generate one with `uv run python -c "import secrets; print(secrets.token_urlsafe(48))"` and keep it private in `.env` or the hosting platform's secret settings.

Unit staff can open the FMS monitor from their unit dashboard. The link is a permanent bearer URL scoped to that unit; anyone with it can view the task display, so only use it on the intended monitor and do not post it publicly. Rotating `FMS_DISPLAY_SIGNING_KEY` invalidates all existing links. The display keeps its last loaded task state in browser `localStorage` and polls for updates every five seconds, resyncing immediately when the browser reports that connectivity has returned.

### 3. Verify Database & Apply Migrations

```powershell
uv run python manage.py check --database default
uv run python manage.py migrate
uv run python manage.py showmigrations core
```

### 4. Run Tests & Local Server

```powershell
uv run python manage.py test
uv run python manage.py runserver
```

### 5. Frontend Build & Assets (Tailwind CSS v4 + HTMX + Alpine.js)

- **CSS Source & Output:** `assets/css/input.css` is compiled via `django-tailwind-cli` (`TAILWIND_CLI_VERSION = '4.3.5'`, standalone binary cached in `.django_tailwind_cli/`, zero Node.js required) into `static/css/app.css`.
- **Vendored & Monitor JS:** Minified `htmx.min.js`, `alpine-collapse.min.js`, `alpine-focus.min.js`, and `alpine.min.js` are self-hosted in `static/js/vendor/` (no external runtime CDNs). The public FMS wall-monitor script lives in `static/js/task-display.js` (`Alpine.data("taskDisplay", ...)`).
- **HTMX + CSRF & Dual-Mode Conventions:** `CSRF_COOKIE_HTTPONLY = True` remains enabled; `core/templates/core/app_base.html` sets `hx-headers='{"X-CSRFToken": "{{ csrf_token }}"}'` on `<body>` and configures `<meta name="htmx-config">` so `400`, `409`, and `422` HTML validation partials swap cleanly. Views check `core.responses.is_htmx(request)` with `@vary_on_headers("HX-Request")` and fall back to standard full-page renders/redirects when JS/HTMX headers are absent.
- **Commands:**
  ```powershell
  uv run python manage.py tailwind build
  uv run python manage.py tailwind watch
  uv run python manage.py collectstatic --noinput
  ```
- **Production / Render Build:** Run `uv run python manage.py tailwind build` before `uv run python manage.py collectstatic --noinput`.

### 6. Local Preview Mode (`manage.py preview`)

When `DATABASE_URL` is unset, you can launch a local SQLite (`db.sqlite3`) preview server seeded with sample accounts and data for one-click role switching:

- `/preview/` — Role chooser
- `/preview/requester/` — Requester Portal (`IF-003`)
- `/preview/unit/` — Unit Staff Operations (`IF-002`)
- `/preview/vpa/` — VPA Oversight & Approvals (`IF-001`)

`manage.py preview` refuses to run if `DATABASE_URL` is set in `.env` or your environment so sample accounts never touch a real Neon database.

Unit Secretaries and Supervisors sign in at `/unit/login/` with their account ID and
15-character passcode. Successful sign-in opens the existing unit operations dashboard at
`/unit/`; failed attempts trigger a five-second cooldown. The shared `/login/` route also
uses the Unit authentication policy for linked unit accounts.

## Passcode Security

Passcode rules are enforced on the server for every registration and login route:

- VPA accounts require exactly 20 characters.
- Unit Secretary/Supervisor accounts require exactly 15 characters.
- Requester accounts require exactly 15 characters.

When an account is created, the submitted passcode is converted by
`core.auth.hash_passcode` into a salted Django cryptographic hash before it is saved in
`UserAccount.passcode_hash`. During login, the system checks the entered length for the
account's role and then verifies the passcode with the stored hash; it never compares or
stores the plaintext value. The shared `/login/` route now applies the same role-specific
length policy as the dedicated VPA, Unit, and Requester portals.

This protects the whole authentication flow: invalid-length passcodes cannot be used to
log in, and a database inspection exposes only salted hashes rather than usable credentials.

### Files changed for this requirement

| File | Why it changed |
| :--- | :--- |
| `core/auth.py` | Added the shared role-to-length policy and enforced it in the shared login authenticator before checking the stored hash. |
| `README.md` | Records the behavior and the security impact in plain language for future maintainers. |

The dedicated role services already use the same hashing helper and already validate their
own lengths, so no database migration or CSS change is needed for this incremental update.

---

## Data Schema Overview (`core/models.py`)

The database implements the **11-entity SRS schema** (`DR-001` through `DR-088`):

| Model | Table | Purpose |
| :--- | :--- | :--- |
| `Office` | `office` | Requesting university offices/departments |
| `Building` | `building` | Campus buildings with optional plumbing area (`A`, `B`, `None`) |
| `UserAccount` | `user_account` | Standalone user accounts (`Requester`, `Unit Secretary or Supervisor`, `VPA`) |
| `Unit` | `unit` | Maintenance units under the VPA with budget limits and intake form details |
| `CrewMember` | `crew_member` | Maintenance personnel assigned to a unit (`Plumbing`, `Carpentry`, `General`) |
| `ServiceRequest` | `service_request` | Submitted web/phone maintenance requests (`SR-YYYY-NNNNN`) |
| `RequestPhoto` | `request_photo` | Supporting photo metadata (`JPG`/`PNG`, `1..5120` KB, Cloudinary URL) |
| `Task` | `task` | Scheduled maintenance task (`1:1` with `ServiceRequest`) |
| `TaskAssignment` | `task_assignment` | Links tasks to assigned/released `CrewMember` records |
| `AuditLogEntry` | `audit_log_entry` | Immutable audit trail for state transitions and security events |
| `Notification` | `notification` | In-app notifications tied to a user and service request |

### Key Architectural Rules & Constraints

- **Immutability (`FR-041`, `BR-17`, `DR-009`):** Every `ForeignKey` and `OneToOneField` uses `on_delete=models.PROTECT`. Accounts and records are never hard-deleted (`UserAccount.is_active` is used for soft deactivation).
- **Explicit Scope Exclusions:** No student accounts (`CON-04`), no inventory/procurement tables (`CON-05`), no QR feedback tables (`CON-06`), and no external auditor roles (`AS-07`).
- **Database Check Constraints & Indexes:**
  - `unit_budget_limit_non_negative`: `budget_limit >= 0.00`
  - `crew_maintenance_level_range`: `maintenance_level` in `1..4`
  - `request_photo_size_kb_range`: `file_size_kb` in `1..5120`
  - `task_priority_level_range`: `priority_level` in `1..4`
  - `task_estimated_cost_non_negative`: `estimated_total_cost >= 0.00`
  - `task_planned_end_after_start`: `planned_end >= planned_start`
  - Indexes: `idx_sr_unit_status`, `idx_sr_requester_submitted`, and `idx_task_queue_priority`

---

## Common Commands

| Command | Description |
| :--- | :--- |
| `uv run python manage.py check` | Run Django system checks |
| `uv run python manage.py tailwind build` | Compile and minify `assets/css/input.css` into `static/css/app.css` |
| `uv run python manage.py tailwind watch` | Watch templates/JS and rebuild `static/css/app.css` during development |
| `uv run python manage.py collectstatic --noinput` | Collect static assets into gitignored `staticfiles/` |
| `uv run python manage.py preview` | Start local SQLite preview server with sample data (requires `DATABASE_URL` unset) |
| `uv run python manage.py makemigrations core` | Generate new migrations for `core` |
| `uv run python manage.py migrate` | Apply migrations to the configured database |
| `uv run python manage.py showmigrations core` | Inspect applied migrations in `core` |
| `uv run python manage.py test` | Run the test suite (uses isolated in-memory SQLite `:memory:`) |
