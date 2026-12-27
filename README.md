# PHOTO GUARD AI
## Unauthorized Photo Usage Detection & Intelligent Monitoring System

A modern, full-stack cybersecurity SaaS web application built with **Python, Flask, SQLite, OpenCV, Pillow, ImageHash, ReportLab, APScheduler, Bootstrap 5, and Chart.js**.

> **Important Notice:** Similarity percentages produced by PHOTO GUARD AI are algorithmic estimates generated via perceptual hashing and local feature matching. They do **not** constitute proof of ownership or unauthorized usage. Manual human verification is always required.

---

## Features

- **Premium Dark-Navy SaaS UI** — Glassmorphism cards, electric blue & purple gradient accents, animated landing page, responsive collapsible sidebar, live notification bell polling, loading radar overlay, and mobile/tablet support.
- **Secure Authentication & Account Isolation** — Registration, Login, Logout, scrypt password hashing, Flask-Login sessions, HttpOnly cookies, Flask-WTF CSRF protection, profile editing, password change, and strict per-user directory & database isolation.
- **Reference Photo Vault** — Register original photos separately from candidate uploads with automatic SHA-256, pHash, dHash, and ORB keypoint fingerprinting.
- **Drag-and-Drop Multi-Upload** — JPG/JPEG/PNG validation via Pillow, 10 MB per-file / 50 MB batch limits, UUID filenames, client previews, and real XHR upload progress bar.
- **Real AI Image Matching Engine** — Combines:
  1. Perceptual Hashing (**pHash**)
  2. Difference Hashing (**dHash**)
  3. **ORB Feature Matching** with CLAHE contrast normalization, Lowe's ratio test, and **RANSAC geometric homography** verification
  4. **HSV 3D Color Histogram** correlation
  - Generates side-by-side **ORB keypoint correspondence visualization PNGs** and classifies pairs as **High Similarity** (`≥ 75%`), **Possible Match** (`45–74.9%`), or **No Strong Match** (`< 45%`).
- **Authorized Website Photo Monitoring** — Integration-ready connectors for Google Custom Search JSON API, Bing Image Search API v7, SerpApi, Authorized JSON Feeds, and Permitted Public Webpages (strictly enforces `robots.txt` and SSRF private-IP blocking).
- **Official Social Media Monitoring Hub** — Transparent configuration cards & step-by-step setup guides for Instagram, Facebook, YouTube, Pinterest, X (Twitter), and Custom Authorized Webhooks. Displays honest **Integration Not Configured** or **Access Unavailable** states instead of fabricating results.
- **Background Scheduler (APScheduler)** — Enable/disable automatic monitoring, configure scan intervals, inspect last/next run times and transparent execution logs, and trigger manual cycles.
- **Instant Deduplicated Alert System** — Unique `dedup_key` prevents repeat alerts for the same discovered image. Includes manual workflow statuses (`New Alert`, `Under Review`, `Verified Match`, `False Positive`, `Resolved`), reviewer notes, and optional SMTP email delivery.
- **Detection History** — Full search, multi-filter, sorting, pagination, CSV export, and delete controls backed by SQLite.
- **Branded PDF Forensic Reports** — ReportLab PDF generator producing single-scan forensic evidence reports (embedded reference, candidate, ORB keypoint map, score gauge, metrics breakdown, disclaimer) and executive portfolio summary reports.

---

## Project Structure

```text
photo_usage_alert_system/
├── app.py                     # Flask app factory, routes, REST APIs, security headers
├── config.py                  # Environment configuration & auto-generated persistent secrets
├── database.py                # SQLite schema (all 9 required tables + generated_reports)
├── auth.py                    # Authentication, profile, settings & Fernet secret encryption
├── image_matching.py          # pHash + dHash + ORB + RANSAC + HSV matching engine
├── website_monitoring.py      # Authorized website APIs, robots.txt & SSRF-safe downloader
├── social_monitoring.py       # Official social platform API connectors & setup guides
├── scheduler.py               # APScheduler background monitoring service
├── alert_manager.py           # Deduplicated alerts, status workflow & optional SMTP email
├── report_generator.py        # ReportLab PDF forensic & executive summary generator
├── requirements.txt
├── .env.example
├── templates/                 # All 16 Jinja2 templates + styled error pages
├── static/                    # CSS design system, JS modules & vector brand logo
├── uploads/                   # Per-user isolated candidate images (auto-created)
├── reference_images/          # Per-user isolated original reference photos (auto-created)
├── reports/                   # Per-user isolated PDFs, match maps & discovered images
└── database/                  # SQLite database (auto-created on first run)
```

---

## Quick Start (Windows / macOS / Linux)

1. **Install dependencies:**
   ```bash
   python -m pip install -r requirements.txt
   ```

2. **(Optional) Configure environment variables:**
   Copy `.env.example` to `.env` to configure optional SMTP email alerts, production HTTPS cookie flags, or custom port.

3. **Start the application:**
   ```bash
   python app.py
   ```

4. **Open in your browser:**
   ```
   http://127.0.0.1:5000
   ```

5. **First-time workflow:**
   - Click **Get Started** to register your isolated account.
   - Open **Reference Photos** and upload 1+ original photographs.
   - Open **Upload Photos** and drag-and-drop test images (try uploading a resized, compressed, or slightly cropped copy alongside an unrelated photo).
   - Open **AI Image Detection** and run a similarity scan.
   - Inspect **Alerts & Notifications**, **Detection History**, and generate a **PDF Report**.

---

## External API Requirements (Optional Online Monitoring)

Online and social monitoring never fabricate results. Configure credentials inside the web UI (stored Fernet-encrypted at rest in SQLite):

| Service | Required Credentials | Notes |
| --- | --- | --- |
| Google Custom Search | API Key + Search Engine ID (`cx`) | Enable Custom Search API in Google Cloud Console |
| Bing Image Search v7 | Azure Subscription Key | Create a Bing Search v7 resource in Azure Portal |
| SerpApi | SerpApi Private API Key | Searches public image results within plan quota |
| Permitted Public Webpage | Public HTTP(S) URL | Checks `robots.txt` and blocks private/loopback IPs |
| Instagram / Facebook | Meta App ID + Access Token | Authorized Business/Creator/Page accounts only |
| YouTube Data API v3 | Google Cloud API Key | Compares public video thumbnails within daily quota |
| Pinterest API v5 | App ID + OAuth Access Token | Approved apps & authorized boards/pins only |
| X API v2 | Bearer Token | Requires an eligible tier permitting media search |

For optional email alerts, set `SMTP_HOST`, `SMTP_PORT`, `SMTP_USERNAME`, `SMTP_PASSWORD`, and `SMTP_FROM_EMAIL` in `.env`.

---

## Install as a Mobile App (PWA) & Cloud Deployment

PHOTO GUARD AI ships ready as a **Progressive Web App (PWA)** with standalone icons, a web manifest (`/manifest.json`), a security-first service worker (`/sw.js` — caches static assets and `/offline` only, never private images or API data), and Render deployment configs (`Procfile`, `render.yaml`, `.gitignore`).

### Test Install Locally (Desktop Chrome / Edge)
Open `http://127.0.0.1:5000` and click the **Install** icon in the address bar or the **Install App** button in the top bar.

### Deploy with HTTPS (Render)
1. Push this repository to GitHub (`.gitignore` excludes `.env`, `database/`, `uploads/`, `reference_images/`, and `reports/`).
2. On [render.com](https://render.com), choose **New → Blueprint** (uses `render.yaml`) or **New → Web Service**:
   - **Build Command:** `pip install -r requirements.txt`
   - **Start Command:** `gunicorn app:app --bind 0.0.0.0:$PORT --workers 1 --threads 4 --timeout 120`
   - **Environment Variables:** `HTTPS_ENABLED=1`, `FLASK_DEBUG=0`, `ENABLE_SCHEDULER=1`, `SECRET_KEY`, `PHOTO_GUARD_ENCRYPTION_KEY`.
   - *(Note: Free-tier ephemeral disks reset SQLite & uploads on restart unless you attach Supabase PostgreSQL + Storage below.)*

### Permanent Free Cloud Storage (Supabase + Render)
To keep user accounts, detection history, alerts, uploaded photos, match maps, and PDF reports **permanently** across Render sleeps and redeploys:
1. Create a free project at [supabase.com](https://supabase.com).
2. In **Project Settings → Database → Connect → Session pooler**, copy the IPv4-compatible PostgreSQL URI (append `?sslmode=require` if absent).
3. In **Project Settings → API**, copy **Project URL** and **service_role** key.
4. Add these Environment Variables on Render:
   - `DATABASE_URL` = your Supabase Session Pooler PostgreSQL URI
   - `SUPABASE_URL` = your Supabase Project URL
   - `SUPABASE_SERVICE_ROLE_KEY` = your Supabase `service_role` secret key
   - `SUPABASE_STORAGE_BUCKET` = `photo-guard-private` (auto-created as a **private** bucket on first upload)
   - `SECRET_KEY` & `PHOTO_GUARD_ENCRYPTION_KEY` = fixed long random strings
   - `HTTPS_ENABLED` = `1`
5. Redeploy — all 10 PostgreSQL tables are created automatically on startup!

### Install on Phone
- **Android (Chrome):** Open your HTTPS URL → **⋮** → **Install app** / **Add to Home screen**.
- **iPhone (Safari):** Open your HTTPS URL → **Share** → **Add to Home Screen**.

