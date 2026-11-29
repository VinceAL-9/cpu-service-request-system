---
name: django-htmx-neon-render
description: >
  Build, test, and deploy full-stack web applications using Django, Django
  Templates, HTMX, Alpine.js, Tailwind CSS, PostgreSQL (Neon), Render, GitHub
  Actions, and uv. Use when scaffolding features, writing views/templates,
  configuring database or deployment files, or updating CI pipelines in this repo.
---

# Tech Stack & Engineering Skill

## Stack Overview

| Layer | Tooling |
| :--- | :--- |
| **Package & Runtime** | `uv` (`pyproject.toml` + `uv.lock`) |
| **Backend** | Django (5.2 LTS or 6.x) + `psycopg[binary]` (v3) |
| **Frontend** | Django Templates + HTMX (`django-htmx`) + Alpine.js + Tailwind CSS (v4 CLI) |
| **Database** | PostgreSQL on Neon (serverless Postgres + PgBouncer) |
| **Hosting** | Render (Web Service + Gunicorn + WhiteNoise) |
| **CI/CD** | GitHub Actions (`astral-sh/setup-uv` + Postgres service container) |

---

## 1. Package Management (`uv`)

- **Never** run bare `python`, `pip`, `pip install`, or `pytest`. Always prefix commands with `uv run`.
- **Adding dependencies:**
  - Runtime: `uv add <package>`
  - Dev/test/lint: `uv add --group dev <package>`
- **Installing in CI/Render:** `uv sync --frozen` (or `uv sync --frozen --no-dev` in production builds).
- Always keep `pyproject.toml` and `uv.lock` committed and in sync. Never generate or maintain a `requirements.txt`.
- Common commands:
  ```bash
  uv run python manage.py runserver
  uv run python manage.py makemigrations
  uv run python manage.py migrate
  uv run pytest
  uv run ruff check .
  uv run ruff format --check .
  ```

---

## 2. Frontend Architecture (HTMX + Alpine.js + Tailwind)

Enforce a strict separation of concerns. Do **not** introduce React, Vue, DRF JSON APIs, or Node.js bundlers unless explicitly requested.

### Division of Responsibility
1. **Django Templates (Source of Truth):** Render all HTML on the server.
   - On **Django 6.0+**, prefer native template partials (`{% partialdef name inline %}...{% endpartialdef %}`) and render `app/page.html#name` directly from views.
   - On **Django 5.2**, isolate HTMX fragments under `templates/<app>/partials/_<name>.html`.
2. **HTMX (Server Communication):** Handle form posts, pagination, filtering, inline edits, and out-of-band swaps (`hx-swap-oob="true"`).
   - Views return **HTML fragments**, not JSON.
   - Use `django-htmx` middleware (`django_htmx.middleware.HtmxMiddleware`) and inspect `request.htmx`.
   - Always include `Vary: HX-Request` on endpoints that return either a full page or a partial depending on `request.htmx` (prevents browser back-button caching bugs).
   - Configure CSRF globally once in `base.html`:
     ```html
     <body hx-headers='{"X-CSRFToken": "{{ csrf_token }}"}'>
     ```
     **Never** use `@csrf_exempt` on HTMX views.
   - Use `HX-Trigger` response headers to fire browser events (e.g., closing modals or showing toast alerts) instead of embedding inline `<script>` tags in swapped fragments.
3. **Alpine.js (Ephemeral Client State Only):**
   - Use strictly for local UI state: dropdowns, modals, tabs, accordions, copy-to-clipboard, and transitions (`x-show`, `x-transition`).
   - Do **not** fetch server data with `fetch()` inside Alpine when HTMX can swap HTML.
   - Bridge HTMX to Alpine via `HX-Trigger` custom events listened to on `window` (e.g., `@close-modal.window="open = false"`).
4. **Tailwind CSS:**
   - Prefer the standalone Tailwind v4 CLI (or `django-tailwind-cli`) using `@import "tailwindcss";` so the repo remains Node-free.
   - Put utility classes directly in templates; avoid custom CSS files and avoid `@apply` except for rare third-party overrides.
   - Keep dynamic class names statically visible to Tailwind's scanner (never construct classes via string concatenation like `bg-{{ color }}-500`).

### Canonical HTMX + Django View Pattern
```python
from django.shortcuts import render
from django.views.decorators.vary import vary_on_headers

@vary_on_headers("HX-Request")
def item_list(request):
    items = Item.objects.select_related("owner").order_by("-created_at")
    context = {"items": items}
    if request.htmx:
        # Django 6.0+ native partial (or "items/partials/_list.html" on 5.2)
        return render(request, "items/list.html#item-list", context)
    return render(request, "items/list.html", context)
```

---

## 3. Backend (Django + Neon PostgreSQL)

### Driver & Connection Rules
- **Driver:** Always use `psycopg[binary]` (psycopg v3). **Never** install `psycopg2` or `psycopg2-binary` (older `libpq` versions trigger Neon SNI errors).
- **Neon Configuration (`settings.py`):**
  - Parse `DATABASE_URL` with `dj-database-url` (with `ssl_require=True` in production).
  - Use Neon's **pooled** connection string (hostname containing `-pooler`) for web traffic.
  - Because Neon's PgBouncer runs in `transaction` pool mode and computes scale to zero after inactivity (default 5 minutes), apply these exact settings:
    ```python
    DATABASES = {
        "default": dj_database_url.config(
            default=os.environ.get("DATABASE_URL"),
            conn_max_age=0,             # Safe with PgBouncer transaction pooling (or <= Neon scale-to-zero)
            conn_health_checks=True,    # Prevents "SSL SYSCALL error: EOF detected" after wake-up
            ssl_require=not DEBUG,
        )
    }
    if not DEBUG:
        DATABASES["default"]["DISABLE_SERVER_SIDE_CURSORS"] = True
    ```
  - If running migrations or DDL that require session-level features, point `DIRECT_DATABASE_URL` (the non-`-pooler` Neon endpoint) at the migration step.

### Django Conventions
- Keep views thin; move multi-step business logic and external calls into `services.py` or custom `QuerySet`/`Manager` methods.
- Prevent N+1 queries with `select_related()` and `prefetch_related()`.
- Validate all mutations with Django `Form` / `ModelForm`; on HTMX validation failure, re-render the form partial with HTTP `422` or `200` (configure `htmx.config.responseHandling` if returning `422`).
- Never hardcode secrets or environment values; read from environment variables (`SECRET_KEY`, `DEBUG`, `ALLOWED_HOSTS`, `CSRF_TRUSTED_ORIGINS`, `DATABASE_URL`).

---

## 4. Deployment (Render)

Render's native Python runtime detects `uv` automatically when `uv.lock` is at the repository root.

- **Python Version:** Set `PYTHON_VERSION` explicitly in `render.yaml` or Render environment variables (Render does not read `.python-version` via `uv` to choose its runtime).
- **Static Files:** Serve static assets (including compiled Tailwind CSS) via **WhiteNoise** (`whitenoise.middleware.WhiteNoiseMiddleware` right after `SecurityMiddleware`, with `CompressedManifestStaticFilesStorage`).
- **Build Command (`build.sh`):**
  ```bash
  #!/usr/bin/env bash
  set -o errexit

  uv sync --frozen --no-dev
  # Build minified Tailwind CSS before collectstatic (adjust command to match repo)
  uv run python manage.py tailwind build
  uv run python manage.py collectstatic --no-input
  uv run python manage.py migrate --no-input
  ```
- **Start Command:**
  ```bash
  uv run gunicorn config.wsgi:application --bind 0.0.0.0:$PORT --workers 2 --threads 4
  ```
  Tune workers/threads conservatively for Render instance RAM and Neon connection limits.
- **Health Check:** Expose a lightweight `/healthz/` endpoint (no heavy queries) and configure `healthCheckPath: /healthz/` in `render.yaml`.
- **Render Proxy Headers:** Configure `SECURE_PROXY_SSL_HEADER = ("HTTP_X_FORWARDED_PROTO", "https")` and populate `ALLOWED_HOSTS` / `CSRF_TRUSTED_ORIGINS` from `RENDER_EXTERNAL_HOSTNAME`.

---

## 5. Testing & CI/CD (GitHub Actions)

### Testing Standards
- Use `pytest` + `pytest-django` via `uv run pytest`.
- Test against **PostgreSQL**, not SQLite, whenever Postgres-specific fields, indexes, constraints, or migrations are involved.
- For every HTMX endpoint, test both:
  1. Standard GET/POST (returns full layout).
  2. HTMX request (`client.get(url, headers={"HX-Request": "true"})`) — assert partial HTML, absence of `<html>`/`<body>` wrapper, `Vary: HX-Request`, and expected `HX-Trigger` headers.

### GitHub Actions Workflow Requirements (`.github/workflows/ci.yml`)
- Trigger on `push` to `main` and all `pull_request` events.
- Use `astral-sh/setup-uv@v5` (with `enable-cache: true`) and a `postgres` service container matching Neon's major Postgres version.
- Run these checks in order:
  1. `uv sync --frozen`
  2. `uv run ruff check .` and `uv run ruff format --check .`
  3. `uv run python manage.py makemigrations --check --dry-run` (fail CI if model changes lack migrations)
  4. `uv run python manage.py check --deploy` (optional non-fatal check or scoped settings check)
  5. `uv run pytest`

---

## 6. Agent Pre-Flight Verification Checklist

Before declaring any task complete, run and verify:
- [ ] `uv run ruff check .` passes with zero errors.
- [ ] `uv run python manage.py makemigrations --check --dry-run` reports no missing migrations.
- [ ] `uv run pytest` passes all unit, view, and HTMX fragment tests.
- [ ] If templates or Tailwind classes changed, verify the CSS build succeeds cleanly.
- [ ] No `pip` commands, `psycopg2` imports, `@csrf_exempt` hacks, or hardcoded secrets were introduced.