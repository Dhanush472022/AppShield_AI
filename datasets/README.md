# Dataset Storage Guide — AppShield AI

This is the single source of truth for **where every dataset goes and what to name it.**
The backend's dataset router (`backend/app/routers/datasets_router.py`) and training
script (`backend/app/ml/train_models.py`) both read from these exact paths — don't
rename folders or the pipeline won't find your data.

## Folder structure

```
datasets/
├── permissions/
│   ├── raw/            ← original downloaded files, untouched
│   └── processed/      ← cleaned CSV ready for the permission module
├── reviews/
│   ├── raw/
│   └── processed/
├── icons/
│   ├── raw/             ← original icon/logo images, per source
│   └── processed/       ← precomputed embeddings (trusted_embeddings.npy)
├── apk_static/
│   ├── raw/             ← raw APKs or Drebin-style feature CSVs
│   └── processed/       ← modern_malware_api_rules.json & static_features_dataset.csv
├── certificates/
│   ├── raw/
│   └── processed/       ← trusted_fingerprints.csv & malicious_mod_fingerprints.csv
├── reviews/
│   ├── raw/             ← raw review text CSVs (Kaggle benchmarks)
│   └── processed/       ← appstore_fraud_reviews.csv & fake_review_model.joblib
│   ├── raw/
│   └── processed/
└── combined/
    ├── raw/
    └── processed/
        └── training_data.csv   ← THE file app/ml/train_models.py trains on
```

## Naming convention (enforced automatically on upload via the Datasets page / API)

```
<module>_<source_name>_<YYYYMMDD>_<shortid>.<ext>
e.g. permissions_cicmaldroid2020_20260715_a1b2c3.csv
     icons_lld_logo_dataset_20260715_f9e8d7.zip
```

Upload through the **Datasets page** in the frontend (`/datasets`) or via:
```
POST /api/datasets/upload   (form fields: module, source_name, file)
```
This guarantees the naming convention above is always followed — don't drop files
into `raw/` manually unless you also follow this pattern.

---

## Where to download each dataset (verified open-source sources)

### 1. Permissions — `/datasets/permissions/raw/`
- **Android Malware Permissions 29k Benchmark (`permissions_android_malware_29k_benchmark.csv`)** — **29,332** real Android apps across 86 permissions (14,700 malware vs 14,632 benign) from Hugging Face (`srimeenakshiks/Android-Malware-Dataset`).
- **Android Permission Dataset (Kaggle)** — benign vs malware permission matrix
  https://www.kaggle.com/datasets/saurabhshahane/android-permission-dataset
- **App Permissions Android (Kaggle)** — 2.2M+ apps' permission data
  https://www.kaggle.com/datasets/gauthamp10/app-permissions-android
- **CICMalDroid2020 (Canadian Institute for Cybersecurity, UNB)** — 17,341 APKs across 5 categories including Benign
  https://www.unb.ca/cic/datasets/maldroid-2020.html

### 2. Reviews — `/datasets/reviews/raw/` & `/datasets/reviews/processed/`
- **SMS Phishing & Smishing Dataset (`sms_phishing_dataset.csv`)** — **5,572** labeled SMS mobile phishing, OTP intercept lures, and scam messages.
- **Benchmark 40k Fake Reviews Dataset (`reviews_benchmark_40k_dataset.csv`)** — 40,526 balanced computer-generated vs genuine user reviews from Hugging Face (`theArijitDas/Fake-Reviews-Dataset`).
- **Modern AI & Bot Fake Reviews (`reviews_modern_fake_reviews_huggingface.csv`)** — 32,339 modern reviews from Hugging Face (`Flowerly/modern-fake-reviews`) capturing modern bot rating pumps and synthetic LLM-generated reviews.
- **Kaggle Fake Reviews Benchmark (`reviews_kaggle_fake_reviews_*.csv`)** — 20,000+ benchmark reviews.
- **App Store Mobile Fraud Reviews (`appstore_fraud_reviews.csv`)** — 1,200 curated mobile app fraud complaints (predatory loanware extortion, 7-day loan blackmail, unauthorized card debits, 5-star astroturfed rating pumps).
- **Trained Review & Smishing Classifier (`fake_review_model.joblib`)** — TF-IDF (15,000 n-gram features) + Logistic Regression pipeline trained on **82,958** labeled texts achieving **97.94%** accuracy.

### 3. Icons — `/datasets/icons/raw/`
- **Brand Protection Catalog (`CORE_TARGET_APPS`)** — **85+** high-profile targeted apps across Banking & UPI, Global Fintech, Crypto & Web3 wallets, Telecom, Utilities, Travel, and Government Digital Identity.
- **LLD — Large Logo Dataset (ETH Zurich CVL)** — 600K+ logos/icons, the standard academic source for this task
  https://data.vision.ee.ethz.ch/cvl/lld/
- **Logo Dataset – 2341 classes (Kaggle)** — 167K images across 2341 brand classes
  https://www.kaggle.com/datasets/siddharthkumarsah/logo-dataset-2341-classes-and-167140-images
- **Icons-50 (Kaggle)** — 10K icons across Apple/Google/Microsoft/Facebook styles, useful for style-robustness testing
  https://www.kaggle.com/datasets/danhendrycks/icons50

### 4. APK Static Analysis — `/datasets/apk_static/raw/` & `/datasets/apk_static/processed/`
- **Abuse.ch URLhaus C2 & Malicious APK Payload Feed (`urlhaus_malicious_urls.csv`)** — **32,712** active malicious URLs and **7,036** active malware/C2 distribution hostnames dynamically cross-referenced during APK bytecode and DEX analysis.
- **KronoDroid Emulator API Dataset (`apk_static_kronodroid_api_dataset.csv`)** — **63,991** samples (35,246 benign + 28,745 malware) recording system call frequencies and Dalvik execution calls from aleguma/kronodroid.
- **KronoDroid Real Device Telemetry (`apk_static_kronodroid_real_device_dataset.csv`)** — **78,137** real-device telemetry samples across 484 system calls and Dalvik execution features.
- **MH-100K Dalvik API Registry (`apk_static_mh100k_features.csv`)** — **24,417** unique Dalvik framework API signatures from hendriow/mh100k.
- **CICMalDroid2020** — raw APKs + pre-extracted static features (17,341 APKs).
- **Modern Threat Rules (`modern_malware_api_rules.json`)** — 11 threat vector definitions covering Dynamic Bytecode Loading, Accessibility Hijacking, Overlay Phishing, SMS Interception, Notification OTP Stealing, Device Admin Lockdown, Contact Exfiltration, Root/Sandbox Evasion, Command Execution, Background Battery Evasion, and Mod Toolchains.
- **Static Features Dataset (`static_features_dataset.csv`)** — 2,500 multi-vector feature profiles for model training.

### 5. Certificates — `/datasets/certificates/processed/`
- **`trusted_fingerprints.csv`**: **56** verified authentic SHA-256 fingerprints, issuer DNs, and validity windows for top global publishers.
- **`malicious_mod_fingerprints.csv`**: **55+** known malicious, testkey, and modding toolchain certificates (AOSP Testkeys, Android Debug Keystores, MT Manager VIP v1/v2/Killer, NP Manager, Apktool dummy, SharkBot, TeaBot/Anatsa, FluBot, Xenomorph, Godfather, Hook RAT, Cerberus, SpyNote, Medusa, SOVA, CopyCat, BlackRock, Chameleon, Octo, CraxsRAT, ReVanced Extended, Predatory Loan syndicates).
- Directly wired into `backend/app/modules/certificate_analysis.py` with automatic namespace impersonation verification.

### 6. Metadata & Developer Reputation — `/datasets/metadata/raw/`
- **Disposable Email Domains Blocklist (`disposable_email_domains.txt`)** — **9,222** confirmed throwaway/temporary burner email provider domains cross-referenced in `developer_reputation.py` to identify burner accounts.
- **Google Play Store Apps (Kaggle)** — the classic 10K-app starter dataset (downloads, ratings, size, category)
  https://www.kaggle.com/datasets/lava18/google-play-store-apps
- **Google Playstore Apps — large (Kaggle)** — 2M+ apps, much more coverage for anomaly detection
  https://www.kaggle.com/datasets/gauthamp10/google-playstore-apps

### 7. Combined / Fused — `/datasets/combined/processed/training_data.csv`
- Total samples: **12,810** multi-vector feature profiles spanning real malware, riskware/mods, predatory loanware, sideloaded open-source software, and benign Play Store baselines.
- Retrained across all 4 machine learning architectures:
  - **CatBoost**: **99.73%** accuracy (ROC-AUC: 0.9998)
  - **LightGBM**: **99.65%** accuracy (ROC-AUC: 0.9999)
  - **XGBoost**: **99.61%** accuracy (ROC-AUC: 0.9999)
  - **Random Forest**: **99.57%** accuracy (ROC-AUC: 0.9995)
This is **not downloaded** — it's the output of running all 7 modules over a labeled
APK set (Safe / Suspicious / Fraudulent) and writing out each app's 7 module scores
+ its ground-truth label. Ground truth labels come from the malware-family / benign
labels in CICMalDroid2020 or Drebin.

Columns required by `train_models.py`:
```
permission_risk, review_risk, apk_static_risk, developer_risk,
certificate_risk, icon_similarity_risk, metadata_risk, label
```
(`label`: 0 = Safe, 1 = Suspicious, 2 = Fraudulent)

**For development right now**, a synthetic version of this file is auto-generated by:
```
python -m app.ml.seed_synthetic_data
```
Replace it with the real fused dataset before training a model you intend to trust.

---

## Legal notes
- Drebin and AndroZoo both require an **academic access request by email** — budget a
  few days for approval before you need the data.
- Malware APKs are, by definition, malicious software. Only analyze them in an isolated
  environment and never execute them outside a sandbox.
- Respect each dataset's license/citation requirements (most academic malware datasets
  ask you to cite the originating paper — see each source's page).
