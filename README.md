# AppShield AI — Fraudulent Android App Detection Platform

AppShield AI is an Android application security and fraud-risk analysis platform. It inspects mobile applications across 8 forensic layers—static DEX bytecode, Android permissions, X.509 certificates, Play Store telemetry, fake-review NLP, developer reputation, visual icon similarity, and screenshot phishing checks—using a 150-tree Random Forest classifier (`99.65%` accuracy/F1, `0.9994` ROC-AUC) and a Gemini-powered AI Security Copilot.

---

## Key Features

- **Multi-Vector Scanning**: Analyze apps from a Google Play Store URL, direct APK download link (with live download progress tracking), local `.apk` upload, Android package name, or SHA-256 hash.
- **Customizable Forensic Scan Scope**: Choose between **Full** (all 8 engines), **Quick**, or **Custom** scan modes—disabled engines are genuinely skipped during execution instead of being treated as zero-risk inputs.
- **8-Layer Concurrent Forensic Pipeline**: Runs in parallel across worker threads with GZip payload compression (~85% transfer size reduction):
  1. **Permission Analysis** — 29.3k benchmark matrix with game/app normalization and deduplication
  2. **Static DEX Bytecode Analysis** — Androguard parsing, suspicious API calls, mod framework detection, and Abuse.ch URLhaus C2 feed matching
  3. **Developer Reputation** — disposable email blocklist (9,200+ domains), publisher signals, and rating telemetry
  4. **X.509 Certificate Integrity** — APK signing certificate inspection and Google Play signing verification
  5. **Review Sentiment & Fake-Review NLP** — TF-IDF + Logistic Regression classifier (lazy-loaded)
  6. **Visual Icon & Brand Clone Similarity** — 648-D multimodal fingerprint (dHash, pHash DCT, HSV histogram, Sobel gradient) using `Pillow` + `NumPy`
  7. **Screenshot UI Inspection** — 64-bit DCT perceptual hashing to catch cloned/phishing UI templates
  8. **Metadata & Store Telemetry** — version history, install count, category, and release signals
- **Random Forest Classifier & Risk Attribution**: 150 bagged decision trees (`max_depth=12`, trained on 12,810 labeled samples with an 80/20 stratified split) delivering **99.65% accuracy/F1**, **0.9994 ROC-AUC**, and **~53 µs** inference latency, paired with feature-level risk attribution and an interactive ROC curve.
- **Smart Google Play Store Search**: Concurrent `US` + `IN` store search with flagship alias/typo resolution, DOM hero `appId` recovery, relevance reranking, and 5-minute in-memory TTL caching (instant on cache hits; ~1s cold live lookups).
- **Reliable Embedded App Icons**: Downloaded Play Store and APK icons are compressed server-side to compact `128×128` WebP data URLs (e.g., ~276 KB PNG → ~8.9 KB base64) with MIME sniffing fallback, paired with `referrerPolicy="no-referrer"` to prevent Google Play CDN `429` blocks.
- **AI Security Copilot**: Direct keep-alive `httpx` client calling the Google Gemini REST API (thinking disabled for ~1.1–1.7s live replies, plus a 60s standalone cache and local SOC heuristic fallback). Supports direct app links inside chat with live APK download progress and automatic dashboard dossier display.
- **Authentication, Security & Per-User Isolation**:
  - Stdlib PBKDF2-SHA256 password hashing and HS256 JWT authentication (zero `passlib`/`python-jose` dependency overhead)
  - Brute-force login rate limiting (`429` + `Retry-After`)
  - Optional Google OAuth 2.0 with signed CSRF `state` verification and single-use authorization code exchange
  - Multi-step OTP password reset with attempt lockout and single-use reset token (`jti`) replay protection
  - Strict per-user data isolation across scan history, dossier access, rescans, deletions, and PDF exports
  - Ephemeral APK sandbox (**Zero-Persistence Policy**) and SSRF protection blocking private, loopback, link-local metadata, and `file://` targets
- **Forensic PDF Dossiers**: On-demand single-app forensic dossiers and executive multi-app batch PDF reports via ReportLab.
- **Dual-Mode Storage**: Zero-config embedded local JSON database (`MONGO_URL=local`) or seamless connection to local/Atlas MongoDB with automatic fallback.
- **Multi-Tab Workspace & Scan History**: Up to 20 concurrent forensic dossier tabs, Play Store-only on-demand re-scanning, and atomic batch scan deletion.

---

## Tech Stack

- **Frontend**: Next.js 14 (App Router), React 18, TypeScript, Tailwind CSS, Lucide Icons, `clsx` (5 runtime packages)
- **Backend**: FastAPI, Uvicorn, Pydantic Settings, HTTPX, Pillow, ReportLab, Androguard, `google-play-scraper` (minimal **14-package** runtime in `backend/requirements.txt`; stdlib auth & `.env` helpers)
- **Machine Learning**: Scikit-Learn (150-tree Random Forest + TF-IDF/Logistic Regression), NumPy, Joblib (`pandas` and `requests` isolated in `backend/requirements-train.txt` for offline training)
- **Database**: Dual-mode embedded local JSON store or MongoDB (Local/Atlas via PyMongo)
- **AI Engine**: Google Gemini REST API (default `gemini-2.5-flash`; configurable via `GEMINI_MODEL`, e.g., `gemini-3-flash-preview`) + local SOC heuristic fallback

---

## System Architecture

```mermaid
flowchart TD
    subgraph Client["1. Client Presentation Layer (Next.js 14 / TypeScript)"]
        UI["Multi-Tab Forensic Workspace (/dashboard)"]
        SCAN_UI["New Scan & Scope Selector (/new-scan)"]
        HIST_UI["Scan History & Batch Purge (/scan-history)"]
        AUTH_UI["Auth & OTP Recovery (/login)"]
        SETTINGS_UI["Settings & Storage (/settings)"]
    end

    subgraph Gateway["2. FastAPI Gateway & Security Layer (Python 3.10+)"]
        AUTH["Stdlib PBKDF2-SHA256 & HS256 JWT + OAuth2 + OTP"]
        SANDBOX["SSRF Guard & Ephemeral APK Sandbox"]
        SCAN_ROUTER["Forensic Pipeline Orchestrator (/api/scan)"]
        COP_ROUTER["AI Copilot Router (/api/copilot)"]
        REP_ROUTER["ReportLab PDF Engine (/api/reports)"]
        META_ROUTER["Models & Datasets Routers (/api/models, /api/datasets)"]
    end

    subgraph Modules["3. 8-Layer Concurrent Forensic Pipeline"]
        M1["Permission Matrix (29.3k)"]
        M2["DEX Bytecode & URLhaus (Androguard)"]
        M3["Developer Reputation (9.2k Disposable Domains)"]
        M4["X.509 Certificate Verifier"]
        M5["Review & Smishing NLP (TF-IDF + LR)"]
        M6["Icon Clone Similarity (Pillow + NumPy)"]
        M7["Screenshot pHash Audit (Pillow + NumPy)"]
        M8["Play Store Metadata & Search"]
    end

    subgraph ML["4. Fusion, Classification & Attribution"]
        FUSION["10-Feature Normalized Vector Fusion"]
        RF["Random Forest (150 Trees, max_depth=12)\n99.65% Acc/F1 | 0.9994 ROC-AUC | ~53 µs"]
        XAI["Feature-Level Risk Attribution"]
    end

    subgraph Data["5. Intelligence & Persistence"]
        LLM["Google Gemini REST API (HTTPX) / Local SOC Fallback"]
        DB[("Dual-Mode Store\nLocal JSON DB (default) or MongoDB")]
    end

    AUTH_UI --> AUTH
    SCAN_UI --> SCAN_ROUTER
    UI --> SCAN_ROUTER
    HIST_UI --> SCAN_ROUTER
    SCAN_ROUTER --> AUTH
    SCAN_ROUTER --> SANDBOX
    SANDBOX --> Modules
    Modules --> FUSION
    FUSION --> RF
    RF --> XAI
    XAI --> SCAN_ROUTER
    SCAN_ROUTER --> DB
    UI <--> COP_ROUTER
    COP_ROUTER --> LLM
    REP_ROUTER --> DB
    SETTINGS_UI --> META_ROUTER
```

### Routes & API Surface

| Layer | Paths |
|---|---|
| **Frontend Pages** | `/login`, `/dashboard`, `/new-scan`, `/scan-history`, `/settings` |
| **Backend Routers** | `/api/auth`, `/api/scan`, `/api/copilot`, `/api/reports`, `/api/models`, `/api/datasets`, `/api/health` |

---

## Prerequisites

- **Node.js**: v18.0.0+ ([Download Node.js](https://nodejs.org/))
- **Python**: 3.10 – 3.13 ([Download Python](https://www.python.org/))
- **Git**: Installed and available on `PATH`
- **MongoDB** *(optional)*: Only needed if you switch `MONGO_URL` away from `local`

---

## Setup & Installation

### 1. Clone the Repository

```bash
git clone https://github.com/Dhanush472022/AppShield_AI.git
cd AppShield_AI
```

### 2. Bootstrap Dependencies & Environment

**Windows (1-click):**
```powershell
.\start-dev.cmd
```

**Cross-platform (Windows, macOS, Linux):**
```bash
npm run setup
```
This initializes `backend/.env` and `frontend/.env.local` from templates, installs frontend packages, creates `backend/venv`, and installs the minimal runtime dependencies from `backend/requirements.txt`.

### 3. Run the Application

```bash
# Standard dev startup (backend + frontend)
npm run dev

# Faster frontend compilation using Next.js Turbopack
npm run dev:turbo
```

- **Frontend Dashboard**: `http://localhost:3000`
- **Backend API**: `http://localhost:8000`
- **Swagger API Docs**: `http://localhost:8000/docs`

### Individual Service Commands

```bash
npm run dev:backend     # FastAPI backend only (port 8000)
npm run dev:frontend    # Next.js frontend only (port 3000)
npm run clean:ports     # Free ports 8000 and 3000 if occupied
```

---

## Default Login Credentials

| Role | Email / Username | Password | Access Level |
|---|---|---|---|
| **System Admin** | `admin@appshield.ai` *(or `admin`)* | `admin123` | Full access, all scan dossiers, model/dataset endpoints |

> Standard user accounts can be created via **Sign Up** on `/login` (or **Google Sign-In** if OAuth is configured). Every user gets an isolated workspace and scan history. Change `ADMIN_PASSWORD` and `SECRET_KEY` before deploying publicly.

---

## Environment Configuration (`backend/.env`)

All external integrations are optional—AppShield AI works out of the box with its embedded local database and heuristic SOC fallback.

```env
ENV=development

# Database: set to "local" for embedded JSON DB, or a MongoDB / Atlas URI
MONGO_URL=local
MONGO_DB=appshield_reports

# Security & Auth (override in production)
SECRET_KEY=change-this-secret-key
ADMIN_USERNAME=admin
ADMIN_PASSWORD=admin123
DESIGNATED_ADMIN_EMAIL=
FRONTEND_URL=http://localhost:3000
CORS_ORIGINS=http://localhost:3000,http://127.0.0.1:3000

# Optional Google OAuth 2.0
GOOGLE_CLIENT_ID=
GOOGLE_CLIENT_SECRET=
GOOGLE_REDIRECT_URI=http://localhost:8000/api/auth/google/callback

# Optional AI Security Copilot (Google Gemini)
GEMINI_API_KEY=
GEMINI_MODEL=gemini-2.5-flash

# Optional SMTP (password reset OTP emails)
SMTP_HOST=smtp.gmail.com
SMTP_PORT=587
SMTP_USER=
SMTP_PASSWORD=
SMTP_FROM_EMAIL=

# Optional Download Limits & Threat Feed Overrides
MAX_APK_SIZE_BYTES=524288000
MAX_DOWNLOAD_SECONDS=300
# TRUSTED_HOST_ALLOWLIST=github.com,google.com,microsoft.com,apple.com
# SUSPICIOUS_REDIRECT_DOMAINS=t.me,telegram.me,bit.ly,tinyurl.com,wa.me,is.gd,cutt.ly,rb.gy
# DISPOSABLE_DOMAINS_PATH=
# URLHAUS_PATH=
# TARGET_BRANDS_PATH=
```

---

## Offline Model Retraining

Runtime dependencies stay minimal in `backend/requirements.txt` (14 packages). To run offline dataset gathering or model retraining scripts, install `requirements-train.txt` first:

```bash
cd backend
pip install -r requirements-train.txt

# Retrain fake-review NLP classifier (TF-IDF + Logistic Regression)
python -m app.ml.train_review_model

# Retrain Random Forest classifier (150 bagged decision trees)
python -m app.ml.train_models
```
