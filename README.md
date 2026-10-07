# AppShield AI — Fraudulent Android App Detection Platform

AppShield AI is an enterprise-grade Android security and fraud-risk intelligence platform. It combines Play Store telemetry, static DEX bytecode analysis, permission guardrails, developer/certificate cryptography, icon and screenshot similarity, multi-model ML ensemble classification, automated SHAP explainability, an interactive AI Security Copilot, and executive PDF dossier generation.

---

## Current Status & Capabilities

| Area | Status / Implementation |
| --- | --- |
| **Frontend** | Modern Next.js (App Router), TypeScript, Tailwind CSS, Recharts telemetry, Lucide icons. |
| **Backend API** | High-performance FastAPI backend with modular routers for scans, models, datasets, reports, auth, and AI copilot. |
| **ML Ensemble** | 4 benchmarked ML classifiers: **LightGBM**, **XGBoost**, **CatBoost**, and **Random Forest**, fused with an ensemble voting head. |
| **AI Security Copilot** | Powered by **Google Gemini (3.5 Flash)** with a built-in local SOC security analyst fallback. Delivers plain-English explanations without jargon. |
| **Risk Scoring Precision** | Normalized 0–100 risk score formatted to **1 decimal place** (e.g. `24.6/100`, `92.0/100`) across all gauges, tabs, cards, tables, and PDF reports. |
| **Critical Permission Guardrail** | Automated high-threat override (elevates to High Risk `92.0`) for unverified off-store apps requesting dangerous privileges (`ALERT_WINDOW`, `SMS`, `ACCESSIBILITY`, `INSTALL_PACKAGES`). |
| **Database & Persistence** | **Local MongoDB** (`mongodb://localhost:27017/appshield_reports`) out of the box with **zero configuration**. Automatically falls back to an embedded local JSON database if MongoDB service is offline. Remote **MongoDB Atlas** supported via `backend/.env`. |
| **Multi-User Isolation** | Isolated scan history per operator email ID. Identity displayed via clean, email-derived initials badges (`SA`, `DB`, `JD`) with zero image uploads. |
| **Authentication Suite** | JWT authentication, **Google OAuth 2.0**, and **6-Digit Email OTP Password Reset** via SMTP. |
| **Multi-Input Scanning** | Supports 5 scan modalities: Google Play Store URL, Direct APK Download URL, Local APK File Upload, Package Name lookup, and SHA-256 Hash query. |
| **Batch Scanning & PDF Reports** | Multi-app batch scanning with on-demand forensic PDF dossiers and executive summary reports. |
| **Dynamic ROC Discrimination Curve** | Live ROC curve calibrated to active classifier architecture with dynamic operating threshold tracking $(\tau, \text{FPR}, \text{TPR})$ mapped directly from scan risk scores, adaptive pill layout, and 5-fold CV test validation. |
| **Pure SVG Vector Interface** | Crisp, professional UI with zero emojis — fully styled with modern Lucide SVG vector iconography and collapsible high-density navigation. |
| **Fully Dynamic Telemetry** | 100% dynamic telemetry across all forensic modules, benchmark comparisons, risk gauges, SHAP explainers, and model operating points. |

---

## Zero-Configuration Clone & Run (Local DB)

AppShield AI is engineered so that **anyone cloning the repository can run the application immediately with zero manual configuration**.

- **Default Database**: Local MongoDB (`mongodb://localhost:27017`) or embedded local file database if MongoDB daemon is not installed.
- **Zero Credentials Needed**: No cloud credentials, API keys, or manual `.env` file copies are required for local development.
- **Automatic Auto-Seeding**: Default system administrator (`admin@appshield.ai`) and baseline forensic scans are pre-populated on first boot.

### Quickstart (Windows 1-Click)

```powershell
# 1. Clone the repository
git clone https://github.com/Dhanush-B-S/fraud-app-detector.git
cd fraud-app-detector/appshield-ai

# 2. Launch with 1-click launcher
.\start-dev.cmd
```

`start-dev.cmd` will automatically:
1. Initialize `backend/.env` from `.env.example` (configured for `mongodb://localhost:27017`).
2. Initialize `frontend/.env.local` from `.env.local.example`.
3. Detect or auto-create the Python virtual environment (`backend/venv`) and install dependencies.
4. Install frontend and root npm packages if missing.
5. Verify local MongoDB on port 27017 (or activate the embedded fallback engine).
6. Boot both backend (`http://localhost:8000`) and frontend (`http://localhost:3000`).

---

### Quickstart (Cross-Platform / Any OS)

```bash
# 1. Clone & enter project
git clone https://github.com/Dhanush-B-S/fraud-app-detector.git
cd fraud-app-detector/appshield-ai

# 2. One-time setup (cross-platform automated bootstrap)
npm run setup

# 3. Start development servers
npm run dev
```

> **Tip:** You can also run `npm run dev` directly without running `npm run setup` — the backend runner (`scripts/dev-backend.js`) will detect missing `.env` files and bootstrap the environment automatically!

---

## Database Architecture: Local vs. Cloud

| Mode | Setup Requirement | Behavior |
| --- | --- | --- |
| **Local MongoDB** *(Default)* | MongoDB Community Server running on `localhost:27017` (`net start MongoDB`) | Connects in milliseconds, initializes indexes, and syncs full scans/users in local database `appshield_reports`. |
| **Embedded Local DB** *(Zero-Install Fallback)* | *None* (No database software required) | If MongoDB service is offline, AppShield AI automatically activates an embedded local JSON file database (`datasets/recent_scans.json`, `datasets/local_users.json`). Everything works seamlessly! |
| **MongoDB Atlas** *(Optional Cloud)* | Provide `MONGO_URL=mongodb+srv://...` in `backend/.env` | Securely connects to remote cloud MongoDB Atlas cluster with TLS CA verification. |

---

## Prerequisites

- **Node.js**: v18.0.0 or higher.
- **Python**: 3.10, 3.11, 3.12, or 3.13.
- **Database**: Local MongoDB Community Server (optional — embedded local DB fallback runs automatically if absent).

---

## Running The Application

### Standard Command

From the project root directory (`appshield-ai`):

```bash
npm run dev
```

This single command automatically:
- Cleans any stale processes on ports `8000` and `3000` using `scripts/clean-ports.js`.
- Launches the **FastAPI backend** on `http://localhost:8000`.
- Launches the **Next.js frontend** on `http://localhost:3000`.
- Supports graceful hot-reloading for both backend and frontend.

### Alternative Commands

* **Windows Batch Launcher**:
  ```powershell
  .\start-dev.cmd
  ```
* **Individual Service Launch**:
  ```powershell
  # Backend only:
  npm run dev:backend
  
  # Frontend only:
  npm run dev:frontend

  # Clean ports manually:
  npm run clean:ports
  ```

Once running, access the dashboard in your browser:
```text
http://localhost:3000
```

---

## Core Features & Workflow

1. **Dashboard (`/dashboard`)**:
   - Live telemetry hero card with 1-decimal Risk Score, AI Certainty, and ML Model consensus.
   - 8-Module forensic security breakdown with plain-English humanized advice.
   - Dynamic ROC Discrimination Curve calibrated to the active ML classifier with real-time operating point $(\tau, \text{FPR}, \text{TPR})$ mapping and model architecture telemetry.
   - Adaptive dual layout: automatically expands ROC diagnostics when visual screenshots are absent (e.g. sideloaded/direct APKs).
   - Multi-tab scanned target strip for instant switching between active audits.
   - Built-in AI Security Copilot drawer for real-time natural language inquiries.
2. **New Scan (`/new-scan`)**:
   - **Play Store URL**: e.g., `https://play.google.com/store/apps/details?id=com.whatsapp`.
   - **APK Direct URL**: Streams remote APK directly to sandboxed analysis engine.
   - **APK Upload**: Local file upload decompiled with Androguard (zero-persistence policy).
   - **Package Name**: e.g., `com.instagram.android`.
   - **SHA-256 Hash**: Instant intelligence query for previously indexed APKs.
3. **Batch Scan (`/batch-scan`)**:
   - Audit multiple apps simultaneously with bulk CSV export and executive batch PDF reporting.
4. **Scan History (`/scan-history`)**:
   - Filter, search, and export previous audits isolated per operator account.
5. **Research & Benchmarks (`/research`)**:
   - Compare F1-score, accuracy, AUC, and inference latency across LightGBM, XGBoost, CatBoost, and Random Forest. Retrain models on-demand.
6. **Datasets Management (`/datasets`)**:
   - Upload and manage custom feature sets and raw training corpora.
7. **Settings & Preferences (`/settings`)**:
   - Operator credentials & password update with strict complexity validation.
   - Scan preferences (default ingestion vector, auto-generate PDF dossier, table density).
   - System telemetry, MongoDB storage monitoring, and protected database purge.
   - Clean email-derived initials monogram badge (`SA`, `DB`, `JD`) with zero image uploads.

---

## Default Credentials & Roles

| Account | Email / Username | Password | Role | Features |
|---|---|---|---|---|
| **System Admin** | `admin@appshield.ai` *(or `admin`)* | `admin123` | Administrator | Full access, model retraining, dataset management |
| **Security Analyst** | `analyst@appshield.ai` | `admin123` | Analyst / User | Isolated scanning & history |

> Configure `ADMIN_USERNAME`, `ADMIN_PASSWORD`, `SECRET_KEY`, and `GEMINI_API_KEY` in `backend/.env` for production environments.

---

## Key API Endpoints

### Scanning & Intelligence
* `POST /api/scan/play-url` — Scan via Play Store URL
* `POST /api/scan/apk-upload` — Upload and audit local APK file
* `POST /api/scan/apk-url` — Download and scan remote APK
* `POST /api/scan/package-name` — Audit by package ID
* `POST /api/scan/hash` — Query historical SHA-256 threat cache
* `POST /api/scan/batch` — Bulk multi-app scan
* `GET  /api/scan/history` — Retrieve operator-specific scan history

### AI Security Copilot
* `POST /api/copilot/chat` — Natural language chat assistant (Gemini + Local SOC engine)
* `GET  /api/copilot/status` — Copilot health and model availability

### PDF Reporting
* `GET  /api/reports/{scan_id}/pdf` — Download forensic single-app PDF dossier
* `POST /api/reports/batch/pdf` — Download executive multi-app batch audit PDF

### Authentication & Account
* `POST /api/auth/login` — OAuth2 password token minting
* `POST /api/auth/signup` — Register new operator
* `POST /api/auth/change-password` — Update operator password with complexity validation
* `GET  /api/auth/google` — Google OAuth 2.0 authentication entrypoint
* `POST /api/auth/forgot-password/send-otp` — Dispatch 6-digit verification code via SMTP
* `POST /api/auth/forgot-password/verify-otp` — Verify OTP token
* `POST /api/auth/forgot-password/reset-password` — Secure password update

---

## Datasets & ML Retraining

AppShield AI includes pre-configured ingestion pipelines for industry-standard benchmark and telemetry datasets across mobile malware, cryptographic certificates, Dalvik bytecode, and app store review fraud:

- **Cryptographic Certificates**: 56 verified enterprise publisher fingerprints (`trusted_fingerprints.csv`) + 43 malicious modding/trojan keys (`malicious_mod_fingerprints.csv`) with automatic package namespace spoofing detection.
- **Modern Bytecode & Dalvik APIs**: **142,128** combined samples from KronoDroid (63,991 emulator + 78,137 real-device telemetry) and **24,417** Dalvik framework APIs from MH-100K, evaluated across 11 modern threat vectors in `modern_malware_api_rules.json`.
- **Review Fraud & NLP**: **77,398** labeled reviews combining Hugging Face modern AI bot reviews, benchmark 40k reviews, and mobile loanware extortion complaints, powering the high-precision review classifier (`fake_review_model.joblib`, **97.78%** accuracy).

### Automated Dataset Ingestion

To re-download and sync all external cybersecurity datasets:

```powershell
cd backend
python -m app.ml.download_external_datasets
```

### Model Retraining & Verification

To retrain the ML classifiers locally:

```powershell
cd backend
# Retrain review fraud NLP classifier:
python -m app.ml.train_review_model

# Retrain ML classifiers on fused dataset:
python -m app.ml.train_models
```

Backend syntax and compilation check:
```powershell
python -m py_compile app/routers/scan.py app/routers/copilot_router.py app/utils/report_generator.py
```

Frontend typecheck and production build:
```powershell
cd ..\frontend
npx tsc --noEmit
npm run build
```
