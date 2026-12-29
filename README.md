# PhishGuard — Phishing URL Detection System

A college-level minor project built with **Python, Django, HTML5, CSS3, Bootstrap 5, JavaScript, and SQLite**.
PhishGuard performs **offline, static, rule-based heuristic URL analysis** to produce a transparent risk score (0–100) and classify URLs as **Legitimate**, **Suspicious**, or **High Risk**.

> **Important Honesty & Safety Notice:**
> - **Heuristic detection is NOT 100% accurate.** False positives (legitimate complex URLs scoring high) and false negatives (clean-looking newly registered phishing domains scoring low) are possible. Treat scores as an educational triage aid, never as a guarantee of safety.
> - **Zero network fetching:** Submitted URLs are **never visited, DNS-resolved, fetched, or executed**. All checks use Python standard-library parsing only (`urllib.parse`, `ipaddress`, `re`).

---

## Features

- **User Authentication:** Registration, login, and CSRF-protected POST-only logout with Django password validators.
- **Offline Heuristic Analysis Engine (`scanner/analyzer.py`):** Evaluates 8 transparent rules:
  1. Missing HTTPS (`http://` vs `https://`)
  2. IP address in hostname (IPv4, IPv6, decimal, hex, dotted-numeric)
  3. Unusual URL length (75+ / 110+ characters)
  4. Suspicious phishing/credential keywords (`login`, `verify`, `account`, `password`, `urgent`, etc.)
  5. Excessive subdomains (aware of common multi-part suffixes like `.co.uk`, `.ac.in`)
  6. Known URL shorteners (`bit.ly`, `tinyurl.com`, `t.co`, etc.)
  7. Suspicious special characters (`@` credential masking, punycode `xn--`, non-standard ports, `//` in path, excessive hyphens, percent-encoding, dense query parameters)
  8. High-abuse/confusing TLDs and brand-lure terms in subdomains
- **Transparent Risk Scoring (0–100):**
  - `0–29` → **Legitimate** (low heuristic risk)
  - `30–59` → **Suspicious** (moderate heuristic risk)
  - `60–100` → **High Risk**
- **Modern Dark Cybersecurity Dashboard:** Real SQLite KPI metrics, Chart.js distribution & top-triggered rules charts, quick scanner with one-click safe RFC-reserved test samples, and recent scans table.
- **URL Anatomy Breakdown:** Displays parsed scheme, subdomain, registered domain, TLD, port, path, and query string as inert plain text (never clickable links).
- **SQLite Scan History:** Searchable, filterable by classification, sortable, paginated history with owner-only isolation and delete action.
- **Django Admin Panel:** Customized admin list view, filters, search, color-coded badges, read-only forensic fields, and fake-insert protection.
- **Security Hardening:** Environment-based `SECRET_KEY`/`DEBUG`, CSRF protection on every POST action, strict scheme/input validation, HTML auto-escaping, HttpOnly session & CSRF cookies, `X_FRAME_OPTIONS = "DENY"`, and `SECURE_CONTENT_TYPE_NOSNIFF = True`.

---

## Project Structure

```text
phishing_url_detector/
├── manage.py
├── requirements.txt
├── .env.example
├── .gitignore
├── README.md
├── config/
│   ├── settings.py          # Env-based secrets, security headers, SQLite config
│   ├── urls.py              # Root URL routing (admin, accounts, scanner)
│   ├── wsgi.py
│   └── asgi.py
├── accounts/
│   ├── forms.py             # Bootstrap-styled Login & Registration forms
│   ├── views.py             # LoginView, POST-only LogoutView, register_view
│   ├── urls.py              # /accounts/login/, /accounts/register/, /accounts/logout/
│   └── tests.py             # Auth & logout CSRF tests
├── scanner/
│   ├── analyzer.py          # Pure-Python offline heuristic detection engine
│   ├── models.py            # URLScan model storing score, breakdown JSON, timestamp
│   ├── forms.py             # URLScanForm with strict URL syntax validation
│   ├── examples.py          # Safe RFC-reserved test URLs
│   ├── admin.py             # Customized read-only forensic Django Admin
│   ├── views.py             # Dashboard, scan submit/detail/delete, history, examples, about
│   ├── urls.py              # App URL routes
│   ├── tests.py             # Unit tests for rules, forms, XSS escaping, owner isolation
│   └── migrations/
│       └── 0001_initial.py
├── templates/
│   ├── base.html
│   ├── accounts/
│   │   ├── login.html
│   │   └── register.html
│   └── scanner/
│       ├── dashboard.html
│       ├── scan_result.html
│       ├── history.html
│       ├── safe_examples.html
│       └── about.html
└── static/
    ├── css/
    │   └── cyber.css        # Dark SOC theme & CSS conic-gradient score gauge
    └── js/
        └── dashboard.js     # Client pre-validation, sample loader, Chart.js rendering
```

---

## Setup & Installation (Windows PowerShell)

1. **Navigate to the project directory:**
   ```powershell
   cd C:\Users\Ashish\.gemini\antigravity\scratch\phishing_url_detector
   ```

2. **Create and activate a virtual environment:**
   ```powershell
   python -m venv .venv
   .\.venv\Scripts\Activate.ps1
   ```

3. **Install dependencies:**
   ```powershell
   pip install -r requirements.txt
   ```

4. **Configure environment variables (recommended):**
   Copy `.env.example` to `.env` and set a strong random `DJANGO_SECRET_KEY`:
   ```powershell
   Copy-Item .env.example .env
   python -c "from django.core.management.utils import get_random_secret_key; print(get_random_secret_key())"
   ```
   Paste the generated key into `DJANGO_SECRET_KEY=` inside `.env`. Never commit `.env`.

5. **Run database migrations:**
   ```powershell
   python manage.py makemigrations
   python manage.py migrate
   ```

6. **Create a superuser for the Django Admin panel:**
   ```powershell
   python manage.py createsuperuser
   ```

7. **Run unit tests:**
   ```powershell
   python manage.py test
   ```

8. **Start the development server:**
   ```powershell
   python manage.py runserver
   ```
   Open `http://127.0.0.1:8000/` in your browser (Admin panel: `http://127.0.0.1:8000/admin/`).

---

## Safe Local Test Examples

Built into `/examples/` — all use RFC 2606 (`example.com`, `example.edu`), RFC 5737 TEST-NET-1 (`192.0.2.x`), or synthetic paths:

| Example | Expected Result |
|---------|----------------|
| `https://www.example.com/docs/getting-started` | **Legitimate** (0/100) |
| `https://library.example.edu/resources/2026/catalog` | **Legitimate** (0/100) |
| `http://bit.ly/demo-safe-test` | **Suspicious** (30/100) |
| `https://secure.login.account.example.com/verify` | **Suspicious** (35/100) |
| `http://192.0.2.45:8080/secure/login/verify-account?password=reset&urgent=1` | **High Risk** |
| `http://paypal.com@secure-login-update-account.verify.example.tk/banking/confirm//signin?session=abc123&token=xyz789&otp=required&step=2` | **High Risk** |

---

## Deploy on Vercel (via GitHub)

Vercel automatically detects `manage.py`, uses `config.wsgi.application`, and runs `collectstatic` because `STATIC_ROOT` is configured.

> **Important:** Vercel serverless functions have an ephemeral, read-only filesystem, so **SQLite (`db.sqlite3`) cannot persist production data**. Attach a free PostgreSQL database (e.g., [Neon](https://neon.tech/) or Vercel Marketplace → Neon) and set `DATABASE_URL`.

1. Push this repository to GitHub.
2. In Vercel, click **Add New → Project** and import your GitHub repository.
3. Add these **Environment Variables** before deploying:
   - `DJANGO_SECRET_KEY` — a strong random key
   - `DJANGO_DEBUG` — `False`
   - `DATABASE_URL` — your PostgreSQL connection string (`postgresql://...?sslmode=require`)
4. Click **Deploy**.
5. Run migrations once from your computer pointing to your production `DATABASE_URL`:
   ```cmd
   set DATABASE_URL=postgresql://user:password@host/dbname?sslmode=require
   python manage.py migrate
   python manage.py createsuperuser
   ```

---

## Production Security Checklist

Before deploying outside localhost:
- Set `DJANGO_DEBUG=False`
- Set a cryptographically random `DJANGO_SECRET_KEY`
- Restrict `DJANGO_ALLOWED_HOSTS` and `DJANGO_CSRF_TRUSTED_ORIGINS` to your domain
- Serve behind HTTPS with a production WSGI server (e.g., Gunicorn) and reverse proxy (e.g., Nginx)
- Keep `requirements.txt` updated and consider pairing heuristics with an offline reputation database or API threat-intelligence feed.
