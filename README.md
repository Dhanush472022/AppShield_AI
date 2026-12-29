# AppShield AI — Fraudulent Android App Detection Platform

AppShield AI is an intelligent Android application security and fraud-risk analysis platform. It analyzes mobile applications across multiple forensic layers—including static DEX bytecode, Android permissions, cryptographic certificates, Play Store telemetry, and visual metadata—using a high-accuracy Random Forest classifier (150 bagged decision trees) and an interactive AI Security Copilot.

---

## Key Features

- **Multi-Vector Scanning**: Audit applications via Google Play Store URL, direct APK download link (with sleek real-time telemetry badge), local APK upload, Android package name, or SHA-256 hash.
- **Live Google Play Store Search & Autocomplete**: Real-time keyword and app title suggestions (`GET /api/scan/search-playstore`) with in-memory TTL caching (<5ms response) and automatic natural app name resolution—enabling instant scanning without requiring users to manually look up Android package identifiers (`com.*.*`).
- **8-Layer Forensic Inspection**: Evaluates Android permissions (29.3k benchmark matrix), Dalvik/DEX system calls, Abuse.ch URLhaus active C2 endpoints, cryptographic certificate fingerprints, burner/disposable email detection (9,200+ domain blocklist), SMS smishing NLP, and developer reputation.
- **High-Precision Random Forest Engine**: Authoritative bagging ensemble of 150 decision trees (`max_depth=12`) delivering **99.65% Accuracy/F1 score**, **0.9994 ROC-AUC**, and microsecond-level (**53 µs**) inference without heavy runtime dependencies.
- **Instant Risk Attribution**: Native microsecond feature attribution and risk-factor breakdown without heavy C++ runtime dependencies.
- **High-Performance Modular UI**: Decoupled, `React.memo`-isolated forensic components ensuring zero UI lag during real-time typing, tab switching, and multi-dossier navigation.
- **Concurrent Forensic Pipeline & GZip Acceleration**: Parallel multi-threaded execution across all 8 forensic inspection engines via worker thread pools, paired with automated GZip payload compression (~85% transfer size reduction) and compound database indexing for sub-second dossier rendering.
- **Dynamic ROC & Telemetry**: Interactive ROC discrimination curve with real-time operating point $(\tau, \text{FPR}, \text{TPR})$ calibrated to the active ML model.
- **Ephemeral Sandbox & Threat Isolation**: Unofficial and sideloaded APK binaries are safely parsed in an isolated sandbox and automatically purged after extraction to prevent malware retention on the host system.
- **Play Store Re-Scan Pipeline**: On-demand re-scanning is exclusively supported for official Google Play Store applications via live store telemetry, preserving immutable forensic integrity for purged off-store binaries (`Sandbox Purged`).
- **AI Security Copilot**: Real-time natural language security analyst powered by Google Gemini (with local SOC fallback) for plain-English threat explanations.
- **Forensic PDF Dossiers**: Generate on-demand single-app forensic dossiers and executive multi-app batch audit PDF reports.
- **Zero-Config Database**: Works out of the box with local MongoDB (`localhost:27017`) or automatically falls back to an embedded local JSON database if MongoDB is not running.
- **Persistent Audit Workspace & Multi-Tab Retention**: Robust workspace tab management preserving active and historical scans when navigating from scan history, with support for up to 20 concurrent forensic dossiers.
- **Atomic Scan History Management**: Complete historical scan logs with instant batch selection across all pages, atomic backend purge from MongoDB Atlas/embedded database and local client storage, and reliable cache invalidation.

---

## Tech Stack

- **Frontend**: Next.js 14 (App Router), TypeScript, Tailwind CSS, Lucide Icons (Modular memoized architecture)
- **Backend**: FastAPI (Python 3.10+), Uvicorn, HTTPX, Pillow, ReportLab, Androguard (stdlib PBKDF2-SHA256 & HS256 JWT auth; minimal 14-package runtime)
- **Machine Learning**: Scikit-Learn (Random Forest 150 Trees, Bagging Architecture), Joblib, NumPy (`pandas` separated to `backend/requirements-train.txt` for offline training)
- **Database**: Dual-mode embedded Local JSON file database with seamless MongoDB (Local/Atlas) auto-switching
- **AI Engine**: Google Gemini REST API (`gemini-3-flash-preview` default via persistent `httpx` client) + Local SOC heuristic engine

---

## System Architecture

AppShield AI follows a decoupled, micro-modular architecture designed for high-throughput forensic analysis, real-time threat intelligence, and zero persistence of untrusted binaries.

```mermaid
flowchart TD
    subgraph Client["1. Client Presentation Layer (Next.js 14 / TypeScript)"]
        UI["Multi-Tab Forensic Workspace (Up to 20 Dossiers)"]
        INPUT["Multi-Vector Ingestion (Play URL / APK / Package / Hash)"]
        COPILOT_UI["Interactive AI Copilot Dock (Live Context)"]
        HIST_UI["Atomic Scan History & Batch Management"]
    end

    subgraph Gateway["2. API Gateway & Routing (FastAPI / Python 3.10+)"]
        AUTH["JWT Authentication & RBAC Engine"]
        SANDBOX["Ephemeral Sandbox (Zero-Persistence Policy)"]
        SCAN_ROUTER["Forensic Pipeline Orchestrator (/api/scan)"]
        COP_ROUTER["Copilot Intelligence Router (/api/copilot)"]
        REP_ROUTER["ReportLab PDF Dossier Engine (/api/reports)"]
    end

    subgraph Modules["3. 8-Layer Forensic Inspection Subsystems"]
        M1["Permission Matrix Analyzer (29.3k Benchmark)"]
        M2["Static DEX Bytecode Analyzer (Androguard & API Calls)"]
        M3["Developer Reputation Engine (9.2k Disposable Domains)"]
        M4["X.509 Cryptographic Certificate Verifier"]
        M5["Review NLP & SMS Smishing Classifier (TF-IDF + LR)"]
        M6["Visual Brand & Icon Phishing Similarity"]
        M7["Screenshot Forensic Audit Engine"]
        M8["Live Play Store Scraper & Telemetry Engine"]
    end

    subgraph ML["4. Fusion Engine & ML Random Forest Classification"]
        FUSION["Feature Vector Fusion Engine (Normalized 0-1)"]
        MODELS["Pure Random Forest Classifier<br/>• 150 Bagged Decision Trees (max_depth=12)<br/>• 99.65% Accuracy / F1 Score<br/>• 0.9994 ROC-AUC | 53 µs Latency"]
        XAI["Native Feature Risk Attribution Breakdown"]
    end

    subgraph Data["5. Intelligence & Persistence Layer"]
        LLM["Google Gemini AI (gemini-2.5-flash / SOC Fallback)"]
        DB[("Dual-Mode Database Engine<br/>• Local / Atlas MongoDB (mongodb://localhost:27017)<br/>• Embedded Local JSON Fallback")]
    end

    INPUT -->|Ingestion Request| SCAN_ROUTER
    SCAN_ROUTER --> AUTH
    SCAN_ROUTER --> SANDBOX
    SANDBOX --> Modules
    Modules --> FUSION
    FUSION --> MODELS
    MODELS --> XAI
    XAI --> SCAN_ROUTER
    SCAN_ROUTER --> DB
    SCAN_ROUTER --> UI
    COPILOT_UI --> COP_ROUTER
    COP_ROUTER --> LLM
    REP_ROUTER --> DB
    HIST_UI <-->|Atomic Sync / Batch Purge| SCAN_ROUTER
```

### Architectural Subsystems & Data Flow

| Layer | Component | Description & Responsibilities |
|---|---|---|
| **Presentation** | Next.js 14 & Tailwind CSS | Responsive SOC dashboard featuring a persistent multi-tab workspace, dynamic ROC discrimination curve, real-time telemetry, and synchronized local client storage. |
| **Gateway** | FastAPI & Uvicorn | Asynchronous REST gateway managing request validation, rate limiting, JWT token verification, and file streaming. |
| **Sandbox** | Ephemeral Isolation Engine | Enforces the *Zero-Persistence Policy*: temporary APK uploads and downloads are safely unpacked, analyzed, and permanently deleted from disk immediately post-analysis. |
| **Forensics** | 8 Inspection Modules | Concurrently extracts signals across DEX opcode calls, dangerous permission matrices, disposable developer domains, Mod framework signatures, and visual brand spoofing. |
| **Fusion & ML** | Random Forest Engine & Risk Attribution | Fuses multi-source metrics into normalized feature vectors, executes predictions via Scikit-Learn Random Forest (150 trees, max_depth=12), and generates instant feature-level risk attributions. |
| **AI Copilot** | Google Gemini & SOC Fallback | Context-aware natural language threat interpreter translating technical opcode anomalies and forensic metrics into plain-English security guidance. |
| **Persistence** | SmartDB (Mongo / Embedded) | Resilient dual-mode database engine connecting to MongoDB if present, or automatically maintaining state using transactional JSON file storage without external dependencies. |

---

## Prerequisites

Before setting up AppShield AI, ensure you have the following installed:

- **Node.js**: v18.0.0 or higher ([Download Node.js](https://nodejs.org/))
- **Python**: 3.10 to 3.13 ([Download Python](https://www.python.org/))
- **Git**: Installed and available in system PATH
- **MongoDB** *(Optional)*: Local MongoDB Community Server running on `localhost:27017`. If MongoDB is not installed, AppShield AI automatically uses its built-in embedded database.

---

## How to Clone and Run

### 1. Clone the Repository

Clone the project from GitHub and navigate into the root directory:

```bash
git clone https://github.com/Dhanush472022/AppShield_AI.git
cd AppShield_AI
```

---

### 2. Setup and Installation

#### Option A: 1-Click Bootstrap (Windows)

On Windows, run the automated launcher script:

```powershell
.\start-dev.cmd
```

This script automatically creates the Python virtual environment, installs backend and frontend dependencies, initializes environment files, and launches both services.

#### Option B: Cross-Platform Setup (Windows, macOS, Linux)

Run the automated setup script from the project root:

```bash
# Install root dependencies and bootstrap the environment
npm run setup
```

The setup script will:
1. Initialize `backend/.env` and `frontend/.env.local` from templates.
2. Install frontend npm dependencies.
3. Create the Python virtual environment (`backend/venv`) and install `requirements.txt`.

---

### 3. Start the Application

Once setup is complete, start both the FastAPI backend and Next.js frontend with:

```bash
npm run dev
```

This starts:
- **Frontend Dashboard**: `http://localhost:3000`
- **Backend API**: `http://localhost:8000`
- **Interactive Swagger API Docs**: `http://localhost:8000/docs`

---

## Default Login Credentials

AppShield AI comes pre-seeded with default operator credentials for instant evaluation:

| Role | Email / Username | Password | Access Level |
|---|---|---|---|
| **System Admin** | `admin@appshield.ai` *(or `admin`)* | `admin123` | Full access, model retraining, dataset management |
| **Security Analyst** | `analyst@appshield.ai` | `admin123` | App scanning, history, reports |

> You can also register a new operator account via the **Sign Up** page.

---

## Environment Configuration (Optional)

AppShield AI works immediately without configuring any environment variables. However, you can customize features in `backend/.env`:

```env
# Database (Default: Local MongoDB on port 27017)
MONGO_URL=mongodb://localhost:27017
MONGO_DB=appshield_reports

# AI Security Copilot (Optional: Add for live Google Gemini responses)
GEMINI_API_KEY=your_gemini_api_key_here
GEMINI_MODEL=gemini-2.5-flash

# SMTP Email Configuration (Optional: for password reset OTP emails)
SMTP_HOST=smtp.gmail.com
SMTP_PORT=587
SMTP_USER=your_email@gmail.com
SMTP_PASSWORD=your_email_app_password
SMTP_FROM_EMAIL=your_email@gmail.com

# Threat Intelligence & Dynamic Security Feeds (Optional Customization)
TRUSTED_HOST_ALLOWLIST=github.com,google.com,microsoft.com,apple.com
SUSPICIOUS_REDIRECT_DOMAINS=t.me,telegram.me,bit.ly,tinyurl.com,wa.me,is.gd,cutt.ly,rb.gy
# DISPOSABLE_DOMAINS_PATH=datasets/metadata/raw/disposable_email_domains.txt
# URLHAUS_PATH=datasets/apk_static/raw/urlhaus_malicious_urls.csv
# TARGET_BRANDS_PATH=datasets/icons/processed/target_brands.json
```


---

## Individual Service Commands

If you prefer to run services individually:

```bash
# Start backend only (FastAPI on port 8000)
npm run dev:backend

# Start frontend only (Next.js on port 3000)
npm run dev:frontend

# Free up ports 8000 and 3000 if blocked
npm run clean:ports
```

---

## Model Retraining & Datasets

To retrain the machine learning models locally on the benchmark dataset:

```bash
cd backend

# Retrain models (requires offline training deps: pip install -r requirements-train.txt)
python -m app.ml.train_review_model

# Retrain Random Forest classifier (150 bagged decision trees)
python -m app.ml.train_models
```

---

## License

This project is licensed under the MIT License.
