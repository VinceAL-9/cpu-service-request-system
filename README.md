# CPU Centralized Service Request and Task Monitoring System

Internal service request and task monitoring system for **Central Philippine University (CPU)** — **VPA / Facilities Management Services (V1)**.

---

## Tech Stack

- **Language:** Python 3.13+ (`.python-version`: `3.13`)
- **Framework:** Django 6.1+
- **Database:** Neon PostgreSQL (`psycopg[binary]`, `dj-database-url`)
- **Configuration:** `python-dotenv`
- **Package Manager:** `uv`

---

## Repository Structure

```text
cpu-service-request-system/
├── config/                 # Django project configuration
│   ├── settings.py         # Neon PostgreSQL, dotenv, INSTALLED_APPS, role & app settings
│   ├── urls.py             # Root URL routing mounting core, vpa, unit, requester, crew
│   ├── asgi.py
│   └── wsgi.py
├── core/                   # Shared domain foundation (models, auth/RBAC, middleware, entry routes)
│   ├── migrations/         # Database migrations (0001_initial.py)
│   ├── models.py           # 11-entity SRS data schema
│   ├── auth.py             # Shared session auth, Unit login cooldown, RBAC, and audit logging
│   ├── middleware.py       # UserAccountSessionMiddleware
│   ├── responses.py        # Shared HTTP response helpers
│   ├── forms.py            # Shared LoginForm
│   ├── views.py            # Shared home/login/logout views
│   ├── urls.py             # Shared routes ("/", "/login/", "/logout/")
│   ├── tests.py            # Schema, RBAC (TC-001), and app-isolation boundary tests
│   ├── admin.py
│   └── apps.py
├── vpa/                    # VPA user-class application (IF-001, "/vpa/")
│   ├── apps.py
│   ├── forms.py            # VPALoginForm
│   ├── services.py         # VPA 20-char passcode auth & 5-second cooldown
│   ├── views.py            # vpa_login_view, vpa_dashboard_view
│   ├── urls.py
│   └── tests.py            # TC-002 VPA authentication & isolation tests
├── unit/                   # Unit Secretary/Supervisor user-class application (IF-002, "/unit/")
│   ├── apps.py
│   ├── forms.py            # Unit staff login form
│   ├── services.py         # Unit-scoped task services
│   ├── views.py            # unit_login_view, unit_dashboard_view
│   ├── urls.py             # Unit staff sign-in ("/unit/login/") and dashboard
│   └── tests.py            # Unit login, dashboard, and task service tests
├── requester/              # Requester user-class application (IF-003, "/requester/")
│   ├── apps.py
│   ├── services.py
│   ├── views.py            # requester_dashboard_view
│   ├── urls.py
│   └── tests.py
├── crew/                   # Crew user-class application ("/crew/")
│   ├── apps.py
│   ├── forms.py            # CrewFilterForm
│   ├── services.py         # Unit-scoped, bounded crew roster & detail services
│   ├── views.py            # Crew roster, detail, and unit task display
│   ├── templates/crew/     # Crew roster, detail, and monitor templates
│   ├── urls.py
│   └── tests.py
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

- `DATABASE_URL` — Pooled Neon PostgreSQL connection string (`postgresql://...`), used for normal runtime with `conn_max_age=600`, `conn_health_checks=True`, and `ssl_require=True`.
- `DIRECT_URL` — Direct (non-pooled) Neon PostgreSQL connection string, automatically used by `config/settings.py` when running `manage.py test` (`conn_max_age=0`, `ssl_require=True`) so test database creation and teardown bypass PgBouncer session locks. It is also primarily used for migrations.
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

- **CSS Source & Output:** `assets/css/input.css` is compiled via `django-tailwind-cli` (standalone Tailwind v4 binary, zero Node.js required) into `static/css/app.css`.
- **Vendored JS:** Minified `htmx.min.js`, `alpine-collapse.min.js`, `alpine-focus.min.js`, and `alpine.min.js` are self-hosted in `static/js/vendor/` (no external runtime CDNs).
- **Commands:**
  ```powershell
  uv run python manage.py tailwind build
  uv run python manage.py tailwind watch
  uv run python manage.py collectstatic --noinput
  ```
- **Production / Render Build:** Run `uv run python manage.py tailwind build` before `uv run python manage.py collectstatic --noinput`.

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
| `uv run python manage.py makemigrations core` | Generate new migrations for `core` |
| `uv run python manage.py migrate` | Apply migrations to Neon PostgreSQL |
| `uv run python manage.py showmigrations core` | Inspect applied migrations in `core` |
| `uv run python manage.py test` | Run the test suite (uses `DIRECT_URL`) |
