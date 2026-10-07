"use client";
import { useState } from "react";
import { useRouter } from "next/navigation";
import {
  Play, Upload, Package, Hash, Loader2,
  Check, Settings2, DownloadCloud, ArrowRight, AlertCircle,
  ChevronDown, ChevronUp, Sparkles, Zap, Trees, Cpu, Flame,
  ShieldCheck, Code2, MessageSquare, UserCheck, Award,
  ImageIcon, Layers, FileText, CheckCircle2, RotateCcw
} from "lucide-react";
import clsx from "clsx";
import Sidebar from "@/components/Sidebar";
import Topbar from "@/components/Topbar";
import { api } from "@/lib/api";
import { NEW_SCAN } from "@/lib/messages";

type IngestionMode = "auto" | "apk_url" | "play_url" | "apk_upload" | "package_name" | "hash";

interface ModeMeta {
  key: IngestionMode;
  label: string;
  icon: any;
  placeholder: string;
}

const INGESTION_MODES: ModeMeta[] = [
  {
    key: "auto",
    label: "Auto-Detect Link",
    icon: Sparkles,
    placeholder: "Paste ANY Play Store URL, direct APK link, package name, or hash...",
  },
  {
    key: "play_url",
    label: "Google Play Store",
    icon: Play,
    placeholder: "https://play.google.com/store/apps/details?id=com.spotify.music",
  },
  {
    key: "apk_url",
    label: "Direct APK Link",
    icon: DownloadCloud,
    placeholder: "https://example.com/app.apk or direct download URL",
  },
  {
    key: "apk_upload",
    label: "Upload APK File",
    icon: Upload,
    placeholder: "Select or drop Android .apk binary file",
  },
  {
    key: "package_name",
    label: "Package Namespace",
    icon: Package,
    placeholder: "com.whatsapp or com.spotify.music",
  },
  {
    key: "hash",
    label: "SHA-256 Hash",
    icon: Hash,
    placeholder: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
  },
];

const ML_MODELS = [
  {
    id: "ensemble",
    name: "Ensemble Soft-Voting Consensus",
    tagline: "Recommended Multi-Model Consensus",
    desc: "Combines LightGBM + Random Forest + XGBoost + CatBoost with precision weighting for maximum robustness.",
    accuracy: "99.9%",
    badge: "Recommended",
    badgeColor: "bg-blue-50 text-blue-700 border-blue-200",
    icon: Sparkles,
  },
  {
    id: "lightgbm",
    name: "LightGBM Classifier",
    tagline: "High-Speed Gradient Boosting",
    desc: "Leaf-wise gradient booster optimized for Dalvik bytecode metrics and permission histograms.",
    accuracy: "99.9%",
    badge: "Top Benchmark",
    badgeColor: "bg-emerald-50 text-emerald-700 border-emerald-200",
    icon: Zap,
  },
  {
    id: "random_forest",
    name: "Random Forest Classifier",
    tagline: "Bagged Decision Forest",
    desc: "100-tree bagging ensemble with out-of-bag cross validation and robust generalization against noise.",
    accuracy: "99.9%",
    badge: "Balanced Trees",
    badgeColor: "bg-teal-50 text-teal-700 border-teal-200",
    icon: Trees,
  },
  {
    id: "catboost",
    name: "CatBoost Classifier",
    tagline: "Categorical Gradient Boost",
    desc: "Symmetric decision trees designed to prevent overfitting on off-store and modded application features.",
    accuracy: "99.8%",
    badge: "Overfitting Guard",
    badgeColor: "bg-amber-50 text-amber-700 border-amber-200",
    icon: Cpu,
  },
  {
    id: "xgboost",
    name: "XGBoost Classifier",
    tagline: "Extreme Gradient Boost",
    desc: "Second-order gradient Hessian boosting with L1/L2 regularization for precise decision boundaries.",
    accuracy: "99.8%",
    badge: "Second-Order Hessian",
    badgeColor: "bg-purple-50 text-purple-700 border-purple-200",
    icon: Flame,
  },
];

const FORENSIC_ENGINES = [
  {
    key: "permission_analysis",
    name: "Permission Privilege Analysis",
    category: "OS Security",
    desc: "Audits declared & dangerous permissions (SMS, Camera, Mic, Accessibility, Install Packages) for capability creep.",
    weight: "25%",
    icon: ShieldCheck,
  },
  {
    key: "apk_static_analysis",
    name: "Static Dalvik Bytecode Decompilation",
    category: "Binary Forensics",
    desc: "Decompiles DEX classes to flag mod signatures (bin.mt.plus), reflection, runtime shell execution, and packers.",
    weight: "20%",
    icon: Code2,
  },
  {
    key: "review_analysis",
    name: "Review Sentiment & Astroturfing NLP",
    category: "Behavioral NLP",
    desc: "DistilBERT & TF-IDF model flags bot-farm review pumps, coordinated 5-star astroturfing, and fraud complaints.",
    weight: "15%",
    icon: MessageSquare,
  },
  {
    key: "developer_reputation",
    name: "Developer Credibility & Track Record",
    category: "Entity Verification",
    desc: "Verifies publisher domain, account age, store verification status, and historical application catalog.",
    weight: "10%",
    icon: UserCheck,
  },
  {
    key: "certificate_analysis",
    name: "X.509 Cryptographic Certificate Audit",
    category: "Signing & Integrity",
    desc: "Inspects APK signing certificates, SHA-256 fingerprints, debug testkeys, self-signed chains, and validity dates.",
    weight: "15%",
    icon: Award,
  },
  {
    key: "icon_similarity",
    name: "Visual Icon Clone & Phishing Check",
    category: "Computer Vision",
    desc: "OpenCV HSV color histograms and Canny edge descriptors detect counterfeit brand cloning of popular apps.",
    weight: "15%",
    icon: ImageIcon,
  },
  {
    key: "screenshot_analysis",
    name: "Screenshot UI Frame Inspection",
    category: "Interface Auditing",
    desc: "Evaluates application screenshots for deceptive overlays, permission spoofing, and fake security banners.",
    weight: "5%",
    icon: Layers,
  },
  {
    key: "metadata_analysis",
    name: "Package Metadata & Manifest Conformance",
    category: "Manifest Conformance",
    desc: "Validates target SDK, API levels, package namespace spoofing, install size anomalies, and content ratings.",
    weight: "5%",
    icon: FileText,
  },
];

export default function NewScanPage() {
  const router = useRouter();

  // Primary Input States
  const [mode, setMode] = useState<IngestionMode>("auto");
  const [inputValue, setInputValue] = useState("");
  const [file, setFile] = useState<File | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  // Collapsible Accordion States (Collapsed by default so page remains sleek & professional)
  const [isModelExpanded, setIsModelExpanded] = useState(false);
  const [isScopeExpanded, setIsScopeExpanded] = useState(false);

  // Model Selection (Default: Ensemble)
  const [selectedModel, setSelectedModel] = useState("ensemble");

  // Forensic Engines Scope (Default: All 8 Enabled)
  const [enabledModules, setEnabledModules] = useState<Record<string, boolean>>({
    permission_analysis: true,
    apk_static_analysis: true,
    review_analysis: true,
    developer_reputation: true,
    certificate_analysis: true,
    icon_similarity: true,
    screenshot_analysis: true,
    metadata_analysis: true,
  });

  // Download Progress for Direct APK Streams
  const [downloadProgress, setDownloadProgress] = useState<{
    percent: number;
    message: string;
    downloadedMb?: number;
    totalMb?: number | null;
    status?: string;
  } | null>(null);

  // Detect link/target type dynamically as user types (like Copilot)
  const detectedTarget = (() => {
    if (file) {
      return {
        type: "apk_upload" as const,
        label: `Local APK Binary: ${file.name}`,
        badge: "Local APK Binary",
        icon: Upload,
        color: "text-purple-700 bg-purple-50 border-purple-200/80",
      };
    }

    const trimmed = inputValue.trim();
    if (!trimmed) {
      return {
        type: "none" as const,
        label: "Ready for input — paste any store link, direct APK link, package, or hash",
        badge: "Smart Ingestion Ready",
        icon: Sparkles,
        color: "text-slate-500 bg-slate-100/70 border-slate-200/60",
      };
    }

    // Play Store URL
    if (
      trimmed.includes("play.google.com") ||
      trimmed.includes("market://") ||
      trimmed.includes("play.app.goo.gl")
    ) {
      const match = trimmed.match(/(?:[?&]|\b)id=([a-zA-Z0-9_]+(?:\.[a-zA-Z0-9_]+)+)/i);
      const pkg = match ? match[1] : null;
      return {
        type: "play_url" as const,
        label: pkg ? `Google Play Store Listing (${pkg})` : "Google Play Store Listing",
        badge: "Google Play Store",
        icon: Play,
        color: "text-emerald-700 bg-emerald-50 border-emerald-200/80",
      };
    }

    // Direct Remote APK URL or General HTTP(S) URL
    const isUrl = trimmed.startsWith("http://") || trimmed.startsWith("https://") || trimmed.startsWith("www.");
    const isApkExt = trimmed.toLowerCase().includes(".apk");
    if (isUrl) {
      return {
        type: "apk_url" as const,
        label: isApkExt ? "Direct Remote APK Binary Stream (.apk)" : "Remote Application Download Stream",
        badge: "Direct Remote APK",
        icon: DownloadCloud,
        color: "text-blue-700 bg-blue-50 border-blue-200/80",
      };
    }

    // SHA-256 Hash
    if (trimmed.length === 64 && /^[a-fA-F0-9]+$/.test(trimmed)) {
      return {
        type: "hash" as const,
        label: `Cryptographic SHA-256 Checksum (${trimmed.slice(0, 12)}...)`,
        badge: "SHA-256 Signature",
        icon: Hash,
        color: "text-amber-700 bg-amber-50 border-amber-200/80",
      };
    }

    // Package Identifier
    if (/^[a-zA-Z][a-zA-Z0-9_]*(?:\.[a-zA-Z0-9_]+)+$/.test(trimmed)) {
      return {
        type: "package_name" as const,
        label: `Android Package Namespace (${trimmed})`,
        badge: "Package Namespace",
        icon: Package,
        color: "text-indigo-700 bg-indigo-50 border-indigo-200/80",
      };
    }

    // Fallback: Package Query
    return {
      type: "package_name" as const,
      label: `Application Identifier Query (${trimmed})`,
      badge: "Target Identifier",
      icon: Package,
      color: "text-slate-700 bg-slate-50 border-slate-200/80",
    };
  })();

  const activeModuleCount = Object.values(enabledModules).filter(Boolean).length;
  const isAllModulesActive = activeModuleCount === FORENSIC_ENGINES.length;
  const activeModelObj = ML_MODELS.find((m) => m.id === selectedModel) || ML_MODELS[0];

  // Helper to toggle a single module
  const toggleModule = (key: string) => {
    setEnabledModules((prev) => {
      const next = { ...prev, [key]: !prev[key] };
      // Prevent unchecking all modules
      if (Object.values(next).every((v) => !v)) {
        return prev;
      }
      return next;
    });
  };

  // Preset Handlers
  const selectAllModules = () => {
    const all: Record<string, boolean> = {};
    FORENSIC_ENGINES.forEach((e) => (all[e.key] = true));
    setEnabledModules(all);
  };

  const selectPreset = (keys: string[]) => {
    const next: Record<string, boolean> = {};
    FORENSIC_ENGINES.forEach((e) => {
      next[e.key] = keys.includes(e.key);
    });
    setEnabledModules(next);
  };

  async function handleScan(e?: React.FormEvent) {
    if (e) e.preventDefault();
    setLoading(true);
    setError(null);
    setDownloadProgress(null);
    let pollTimer: ReturnType<typeof setInterval> | null = null;

    try {
      let result;
      const trimmed = inputValue.trim();

      // Compile enabled modules string for API
      const activeKeysList = Object.entries(enabledModules)
        .filter(([, active]) => active)
        .map(([k]) => k);
      const modulesParam = activeKeysList.length === FORENSIC_ENGINES.length ? "all" : activeKeysList.join(",");

      // 1. File Upload
      if (mode === "apk_upload" || file) {
        if (!file) throw new Error("Please select an APK file to upload.");
        result = await api.scanApkUpload(file, selectedModel, modulesParam);
      } else if (!trimmed) {
        throw new Error(NEW_SCAN.errors.noInput);
      } else {
        // Resolve target type dynamically from detectedTarget or explicit mode
        const targetType = mode !== "auto" ? mode : detectedTarget.type;

        if (targetType === "hash") {
          result = await api.scanByHash(trimmed, selectedModel, modulesParam);
        } else if (targetType === "play_url") {
          result = await api.scanPlayUrl(trimmed, selectedModel, modulesParam);
        } else if (targetType === "apk_url") {
          // Direct APK URL (mod / non-store / off-store)
          const trackerId = `track-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`;
          setDownloadProgress({
            percent: 5,
            message: "Connecting to remote APK server...",
            status: "connecting",
          });

          let elapsed = 0;
          pollTimer = setInterval(async () => {
            elapsed += 0.5;
            try {
              const prog = await api.getApkDownloadProgress(trackerId);
              if (prog && prog.message) {
                if (prog.status === "error") {
                  setError(prog.message);
                }
                setDownloadProgress({
                  percent: prog.percent ?? 0,
                  message: prog.message,
                  downloadedMb: prog.downloaded_mb,
                  totalMb: prog.total_mb,
                  status: prog.status,
                });
              } else if (elapsed > 2) {
                setDownloadProgress((prev) => ({
                  percent: prev?.percent || 5,
                  message: `Negotiating stream (${Math.round(elapsed)}s)...`,
                  status: "connecting",
                }));
              }
            } catch {}
          }, 500);

          try {
            result = await api.scanApkUrl(trimmed, selectedModel, trackerId, modulesParam);
          } finally {
            if (pollTimer) clearInterval(pollTimer);
          }
        } else {
          // Package identifier
          result = await api.scanPackageName(trimmed, selectedModel, modulesParam);
        }
      }

      if (result) {
        const currentUserEmail = (api.adminEmail() || "").toLowerCase();
        if (!result.user_email && currentUserEmail) {
          result.user_email = currentUserEmail;
          result.scanned_by = currentUserEmail;
        }
        if (typeof window !== "undefined") {
          try {
            sessionStorage.setItem("appshield_last_scan", JSON.stringify(result));
            if (currentUserEmail) {
              sessionStorage.setItem(`appshield_last_scan_${currentUserEmail}`, JSON.stringify(result));
            }
            if (result.scan_id) {
              sessionStorage.setItem(`appshield_scan_${result.scan_id}`, JSON.stringify(result));
            }
          } catch {}
        }
      }

      if (result?.scan_id) {
        router.push(`/dashboard?scan_id=${result.scan_id}`);
      } else {
        router.push("/dashboard");
      }
    } catch (e: any) {
      setError(e.message || NEW_SCAN.errors.scanFailed);
    } finally {
      if (pollTimer) clearInterval(pollTimer);
      setLoading(false);
      setDownloadProgress(null);
    }
  }

  return (
    <div className="flex bg-[#f8fafc] min-h-screen text-slate-800 font-sans">
      <Sidebar />
      <main className="flex-1 min-h-screen pb-20 overflow-x-hidden">
        <Topbar
          title="New Forensic Scan"
          subtitle="Submit any application link, package, or APK for multi-vector threat inspection"
        />

        <div className="px-6 lg:px-8 py-6 max-w-5xl mx-auto space-y-6">

          {/* ── TOP SECTION: Main Universal Ingestion Terminal Card ────────────── */}
          <div className="bg-white border border-slate-200/90 rounded-2xl p-6 sm:p-7 shadow-sm">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 mb-5">
              <div>
                <h2 className="text-base font-bold text-slate-900 tracking-tight flex items-center gap-2">
                  <span>Universal Application Ingestion</span>
                  <span className="text-[11px] font-semibold text-blue-700 bg-blue-50 px-2.5 py-0.5 rounded-full border border-blue-200/70 font-mono">
                    Smart Intent Engine
                  </span>
                </h2>
                <p className="text-xs text-slate-500 mt-0.5">
                  Paste any Google Play link, direct APK download URL, package ID, or upload a local binary.
                </p>
              </div>

              {/* Mode Pills (Allows Quick Manual Override if desired) */}
              <div className="flex items-center gap-1 p-1 bg-slate-100 rounded-lg border border-slate-200/60 overflow-x-auto self-start sm:self-auto">
                {INGESTION_MODES.slice(0, 4).map((m) => {
                  const Icon = m.icon;
                  const isActive = mode === m.key;
                  return (
                    <button
                      key={m.key}
                      type="button"
                      onClick={() => {
                        setMode(m.key);
                        if (m.key === "apk_upload") {
                          setInputValue("");
                        } else {
                          setFile(null);
                        }
                        setError(null);
                      }}
                      className={clsx(
                        "flex items-center gap-1.5 px-2.5 py-1 rounded-md text-[11px] font-semibold transition-all cursor-pointer whitespace-nowrap",
                        isActive
                          ? "bg-white text-slate-900 shadow-xs"
                          : "text-slate-600 hover:text-slate-900"
                      )}
                    >
                      <Icon size={12} className={isActive ? "text-blue-600" : "text-slate-400"} />
                      <span>{m.label}</span>
                    </button>
                  );
                })}
              </div>
            </div>

            {/* Input Form Body */}
            <form onSubmit={handleScan} className="space-y-4">
              {mode === "apk_upload" || file ? (
                /* APK File Upload Box */
                <div
                  onClick={() => document.getElementById("apk-file-input")?.click()}
                  className="p-8 text-center cursor-pointer bg-slate-50 hover:bg-slate-50/80 border-2 border-dashed border-slate-300 hover:border-blue-500 rounded-xl transition-all group"
                >
                  <Upload size={32} className="mx-auto text-slate-400 group-hover:text-blue-600 mb-2.5 transition-colors" />
                  <p className="text-xs font-bold text-slate-900">
                    {file ? file.name : "Click or drag & drop Android package file (.apk)"}
                  </p>
                  <p className="text-[11px] text-slate-400 mt-1">
                    Supports up to 500MB • Dalvik bytecode & AndroidManifest automatically extracted
                  </p>
                  {file && (
                    <div className="mt-3 inline-flex items-center gap-1.5 px-3 py-1 bg-emerald-50 text-emerald-700 text-xs font-medium rounded-full border border-emerald-200">
                      <CheckCircle2 size={13} />
                      <span>Ready for analysis: {(file.size / (1024 * 1024)).toFixed(2)} MB</span>
                    </div>
                  )}
                  <input
                    id="apk-file-input"
                    type="file"
                    accept=".apk"
                    className="hidden"
                    onChange={(e) => {
                      const selected = e.target.files?.[0] ?? null;
                      if (selected && selected.size > 500 * 1024 * 1024) {
                        setError(`Selected file (${(selected.size / (1024 * 1024)).toFixed(1)}MB) exceeds 500MB limit.`);
                        setFile(null);
                        return;
                      }
                      setError(null);
                      setFile(selected);
                    }}
                  />
                </div>
              ) : (
                /* Universal Text Input Box */
                <div className="space-y-2">
                  <div className="relative">
                    <div className="absolute inset-y-0 left-0 pl-3.5 flex items-center pointer-events-none text-slate-400">
                      <detectedTarget.icon size={16} className="text-slate-500" />
                    </div>
                    <input
                      type="text"
                      value={inputValue}
                      onChange={(e) => {
                        setInputValue(e.target.value);
                        setError(null);
                      }}
                      placeholder={
                        mode === "auto"
                          ? "Paste ANY link (Play Store, direct APK download, package ID, or hash)..."
                          : INGESTION_MODES.find((m) => m.key === mode)?.placeholder || "Enter target link or identifier..."
                      }
                      className="w-full h-11 pl-10 pr-24 text-xs font-mono text-slate-900 placeholder:text-slate-400 bg-slate-50 border border-slate-200 rounded-xl focus:outline-none focus:bg-white focus:border-blue-500 focus:ring-2 focus:ring-blue-100 transition-all"
                    />

                    {inputValue && (
                      <button
                        type="button"
                        onClick={() => setInputValue("")}
                        className="absolute inset-y-0 right-2 my-auto h-7 px-2.5 text-[11px] font-medium text-slate-400 hover:text-slate-700 transition-colors cursor-pointer"
                      >
                        Clear
                      </button>
                    )}
                  </div>

                  {/* Live Auto-Detection Status Indicator */}
                  <div className="flex flex-wrap items-center justify-between gap-2 pt-0.5">
                    <div className={clsx("inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md text-[11px] font-medium border transition-all", detectedTarget.color)}>
                      <detectedTarget.icon size={12} className="shrink-0" />
                      <span className="font-semibold">{detectedTarget.badge}:</span>
                      <span className="truncate max-w-[340px] sm:max-w-md">{detectedTarget.label}</span>
                    </div>

                    {/* Quick Samples */}
                    <div className="flex items-center gap-2 text-[11px] text-slate-400">
                      <span>Quick try:</span>
                      <button
                        type="button"
                        onClick={() => {
                          setMode("auto");
                          setFile(null);
                          setInputValue("https://play.google.com/store/apps/details?id=com.spotify.music");
                        }}
                        className="text-blue-600 hover:underline font-mono text-[10px] cursor-pointer"
                      >
                        Spotify
                      </button>
                      <span>•</span>
                      <button
                        type="button"
                        onClick={() => {
                          setMode("auto");
                          setFile(null);
                          setInputValue("com.whatsapp");
                        }}
                        className="text-blue-600 hover:underline font-mono text-[10px] cursor-pointer"
                      >
                        WhatsApp
                      </button>
                      <span>•</span>
                      <button
                        type="button"
                        onClick={() => {
                          setMode("auto");
                          setFile(null);
                          setInputValue("https://example.com/builds/gbwhatsapp-mod.apk");
                        }}
                        className="text-blue-600 hover:underline font-mono text-[10px] cursor-pointer"
                      >
                        GBWhatsApp Mod
                      </button>
                    </div>
                  </div>
                </div>
              )}

              {/* Error Callout */}
              {error && (
                <div className="bg-rose-50 border border-rose-200 text-rose-700 rounded-xl p-3.5 flex items-center gap-2.5 text-xs font-medium">
                  <AlertCircle size={16} className="shrink-0 text-rose-600" />
                  <span>{error}</span>
                </div>
              )}

              {/* Real-time Streaming Download Progress */}
              {loading && downloadProgress && (
                <div className="p-4 rounded-xl border border-blue-200 bg-blue-50/70 flex flex-col gap-2.5">
                  <div className="flex items-center justify-between text-xs font-semibold text-slate-800">
                    <div className="flex items-center gap-2">
                      <DownloadCloud size={16} className="text-blue-600 animate-bounce" />
                      <span>{downloadProgress.message}</span>
                    </div>
                    <span className="font-mono text-blue-700 font-bold">{downloadProgress.percent}%</span>
                  </div>
                  <div className="w-full h-2 bg-slate-200 rounded-full overflow-hidden">
                    <div
                      className="h-full bg-blue-600 rounded-full transition-all duration-300"
                      style={{ width: `${Math.max(downloadProgress.percent, 8)}%` }}
                    />
                  </div>
                  {downloadProgress.downloadedMb !== undefined && (
                    <div className="text-[11px] text-slate-500 font-mono flex items-center justify-between">
                      <span>Streamed: {downloadProgress.downloadedMb} MB</span>
                      <span>{downloadProgress.totalMb ? `Total: ${downloadProgress.totalMb} MB` : "Zero-Persistence Storage"}</span>
                    </div>
                  )}
                </div>
              )}

              {/* Primary Scan Button */}
              <button
                type="submit"
                disabled={loading || (mode === "apk_upload" ? !file : !inputValue.trim() && !file)}
                className="w-full h-11 rounded-xl bg-blue-600 hover:bg-blue-700 text-white font-semibold text-xs sm:text-sm transition-all flex items-center justify-center gap-2 cursor-pointer disabled:opacity-40 disabled:cursor-not-allowed shadow-sm hover:shadow active:scale-[0.99]"
              >
                {loading ? (
                  <div className="flex items-center gap-2.5">
                    <Loader2 size={16} className="animate-spin" />
                    <span>Executing Forensic Inspection Pipeline ({activeModuleCount} Engines · {activeModelObj.name})...</span>
                  </div>
                ) : (
                  <div className="flex items-center gap-2">
                    <span>Run Multi-Vector Security Scan</span>
                    <ArrowRight size={15} />
                  </div>
                )}
              </button>
            </form>
          </div>

          {/* ── COLLAPSIBLE SECTION 1: ML Model Selection ──────────────────────── */}
          <div className="bg-white border border-slate-200/90 rounded-2xl shadow-sm overflow-hidden transition-all">
            <div
              onClick={() => setIsModelExpanded(!isModelExpanded)}
              className="px-6 py-4 flex items-center justify-between cursor-pointer hover:bg-slate-50/70 transition-colors select-none"
            >
              <div className="flex items-center gap-3">
                <div className="w-8 h-8 rounded-lg bg-blue-50 border border-blue-200/60 flex items-center justify-center text-blue-600">
                  <Sparkles size={16} />
                </div>
                <div>
                  <div className="flex items-center gap-2">
                    <h3 className="text-xs font-bold text-slate-900 uppercase font-mono tracking-wider">
                      Machine Learning Classifier
                    </h3>
                    <span className="text-[10px] font-semibold text-slate-400">
                      • {isModelExpanded ? "Custom Model Active" : "Click to Switch"}
                    </span>
                  </div>
                  <p className="text-xs text-slate-500 mt-0.5 flex items-center gap-1.5">
                    <span>Active:</span>
                    <span className="font-semibold text-slate-800">{activeModelObj.name}</span>
                    <span className="text-[10px] text-blue-600 font-mono">({activeModelObj.accuracy} Acc)</span>
                  </p>
                </div>
              </div>

              <div className="flex items-center gap-2">
                <span className="hidden sm:inline-block text-[11px] font-mono text-slate-500 px-2 py-0.5 bg-slate-100 rounded border border-slate-200/60">
                  {selectedModel === "ensemble" ? "Ensemble Soft-Voting (Default)" : "Single Model Mode"}
                </span>
                <button
                  type="button"
                  className="w-7 h-7 rounded-lg bg-slate-100 hover:bg-slate-200 text-slate-600 flex items-center justify-center transition-colors"
                >
                  {isModelExpanded ? <ChevronUp size={15} /> : <ChevronDown size={15} />}
                </button>
              </div>
            </div>

            {/* Expanded Model Matrix */}
            {isModelExpanded && (
              <div className="px-6 pb-6 pt-2 border-t border-slate-100 space-y-4">
                <div className="flex items-center justify-between text-xs text-slate-500">
                  <span>Select which AI model handles multi-feature inference and risk estimation:</span>
                  {selectedModel !== "ensemble" && (
                    <button
                      type="button"
                      onClick={() => setSelectedModel("ensemble")}
                      className="text-blue-600 hover:underline font-semibold text-[11px] cursor-pointer flex items-center gap-1"
                    >
                      <RotateCcw size={11} />
                      <span>Reset to Ensemble Consensus</span>
                    </button>
                  )}
                </div>

                <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3">
                  {ML_MODELS.map((model) => {
                    const isSelected = selectedModel === model.id;
                    const Icon = model.icon;
                    return (
                      <div
                        key={model.id}
                        onClick={() => setSelectedModel(model.id)}
                        className={clsx(
                          "relative p-4 rounded-xl border transition-all cursor-pointer select-none flex flex-col justify-between gap-3",
                          isSelected
                            ? "bg-blue-50/30 border-blue-500 ring-2 ring-blue-100 shadow-xs"
                            : "bg-white border-slate-200/80 hover:border-slate-300 hover:bg-slate-50/50"
                        )}
                      >
                        <div>
                          <div className="flex items-start justify-between gap-2 mb-1.5">
                            <div className="flex items-center gap-2">
                              <div
                                className={clsx(
                                  "w-6 h-6 rounded-md flex items-center justify-center",
                                  isSelected ? "bg-blue-600 text-white" : "bg-slate-100 text-slate-600"
                                )}
                              >
                                <Icon size={13} />
                              </div>
                              <span className="text-xs font-bold text-slate-900 leading-snug">
                                {model.name}
                              </span>
                            </div>
                            <span className={clsx("text-[10px] font-mono font-bold px-1.5 py-0.5 rounded border shrink-0", model.badgeColor)}>
                              {model.accuracy}
                            </span>
                          </div>

                          <p className="text-[11px] text-slate-500 leading-relaxed font-sans line-clamp-2">
                            {model.desc}
                          </p>
                        </div>

                        <div className="flex items-center justify-between pt-1 border-t border-slate-100 text-[10px] font-mono text-slate-400">
                          <span>{model.tagline}</span>
                          <span className={clsx("font-bold flex items-center gap-1", isSelected ? "text-blue-600" : "text-slate-400")}>
                            {isSelected ? (
                              <>
                                <Check size={11} strokeWidth={3} />
                                <span>Active</span>
                              </>
                            ) : (
                              <span>Select</span>
                            )}
                          </span>
                        </div>
                      </div>
                    );
                  })}
                </div>
              </div>
            )}
          </div>

          {/* ── COLLAPSIBLE SECTION 2: Forensic Scope & Engine Selection ────── */}
          <div className="bg-white border border-slate-200/90 rounded-2xl shadow-sm overflow-hidden transition-all">
            <div
              onClick={() => setIsScopeExpanded(!isScopeExpanded)}
              className="px-6 py-4 flex items-center justify-between cursor-pointer hover:bg-slate-50/70 transition-colors select-none"
            >
              <div className="flex items-center gap-3">
                <div className="w-8 h-8 rounded-lg bg-indigo-50 border border-indigo-200/60 flex items-center justify-center text-indigo-600">
                  <Settings2 size={16} />
                </div>
                <div>
                  <div className="flex items-center gap-2">
                    <h3 className="text-xs font-bold text-slate-900 uppercase font-mono tracking-wider">
                      Forensic Inspection Scope & Engines
                    </h3>
                    <span className="text-[10px] font-semibold text-slate-400">
                      • {isScopeExpanded ? "Customizing Engines" : "Click to Switch Scope"}
                    </span>
                  </div>
                  <p className="text-xs text-slate-500 mt-0.5 flex items-center gap-1.5">
                    <span>Scope:</span>
                    <span className="font-semibold text-slate-800">
                      {isAllModulesActive ? "All 8 Forensic Engines Active" : `${activeModuleCount} of 8 Engines Active`}
                    </span>
                    <span className="text-[10px] text-indigo-600 font-mono">
                      {isAllModulesActive ? "(Full Security Suite)" : "(Custom Targeted Audit)"}
                    </span>
                  </p>
                </div>
              </div>

              <div className="flex items-center gap-2">
                <span className={clsx(
                  "hidden sm:inline-block text-[11px] font-mono px-2 py-0.5 rounded border",
                  isAllModulesActive
                    ? "bg-slate-100 text-slate-600 border-slate-200/60"
                    : "bg-indigo-50 text-indigo-700 border-indigo-200/70 font-bold"
                )}>
                  {activeModuleCount} / 8 Engines
                </span>
                <button
                  type="button"
                  className="w-7 h-7 rounded-lg bg-slate-100 hover:bg-slate-200 text-slate-600 flex items-center justify-center transition-colors"
                >
                  {isScopeExpanded ? <ChevronUp size={15} /> : <ChevronDown size={15} />}
                </button>
              </div>
            </div>

            {/* Expanded Scope Matrix */}
            {isScopeExpanded && (
              <div className="px-6 pb-6 pt-2 border-t border-slate-100 space-y-4">
                {/* Presets Toolbar */}
                <div className="flex flex-wrap items-center justify-between gap-2 pb-2 border-b border-slate-100 text-xs">
                  <div className="flex items-center gap-1.5 text-slate-500">
                    <span className="font-semibold text-slate-700">Quick Presets:</span>
                    <button
                      type="button"
                      onClick={selectAllModules}
                      className={clsx(
                        "px-2.5 py-1 rounded-md text-[11px] font-medium border cursor-pointer transition-colors",
                        isAllModulesActive ? "bg-slate-900 text-white border-slate-900" : "bg-slate-100 text-slate-700 border-slate-200 hover:bg-slate-200"
                      )}
                    >
                      All 8 Engines (Default)
                    </button>
                    <button
                      type="button"
                      onClick={() => selectPreset(["permission_analysis"])}
                      className={clsx(
                        "px-2.5 py-1 rounded-md text-[11px] font-medium border cursor-pointer transition-colors",
                        activeModuleCount === 1 && enabledModules.permission_analysis
                          ? "bg-slate-900 text-white border-slate-900"
                          : "bg-slate-100 text-slate-700 border-slate-200 hover:bg-slate-200"
                      )}
                    >
                      Permissions Only
                    </button>
                    <button
                      type="button"
                      onClick={() => selectPreset(["apk_static_analysis"])}
                      className={clsx(
                        "px-2.5 py-1 rounded-md text-[11px] font-medium border cursor-pointer transition-colors",
                        activeModuleCount === 1 && enabledModules.apk_static_analysis
                          ? "bg-slate-900 text-white border-slate-900"
                          : "bg-slate-100 text-slate-700 border-slate-200 hover:bg-slate-200"
                      )}
                    >
                      Bytecode Only
                    </button>
                    <button
                      type="button"
                      onClick={() => selectPreset(["permission_analysis", "apk_static_analysis", "certificate_analysis"])}
                      className="px-2.5 py-1 rounded-md text-[11px] font-medium border bg-slate-100 text-slate-700 border-slate-200 hover:bg-slate-200 cursor-pointer"
                    >
                      Core APK Integrity
                    </button>
                  </div>

                  <span className="text-[11px] font-mono text-slate-400">
                    {activeModuleCount} of {FORENSIC_ENGINES.length} Enabled
                  </span>
                </div>

                {/* 8 Forensic Engine Cards */}
                <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                  {FORENSIC_ENGINES.map((engine) => {
                    const isChecked = Boolean(enabledModules[engine.key]);
                    const Icon = engine.icon;
                    return (
                      <div
                        key={engine.key}
                        onClick={() => toggleModule(engine.key)}
                        className={clsx(
                          "p-3.5 rounded-xl border transition-all cursor-pointer select-none flex items-start gap-3",
                          isChecked
                            ? "bg-white border-slate-300 shadow-2xs hover:border-slate-400"
                            : "bg-slate-50/60 border-slate-200/60 opacity-60 hover:opacity-85"
                        )}
                      >
                        <div
                          className={clsx(
                            "w-5 h-5 rounded flex items-center justify-center shrink-0 mt-0.5 transition-colors",
                            isChecked ? "bg-blue-600 text-white" : "border border-slate-300 bg-white"
                          )}
                        >
                          {isChecked && <Check size={13} strokeWidth={3} />}
                        </div>

                        <div className="flex-1 min-w-0">
                          <div className="flex items-center justify-between gap-1 mb-0.5">
                            <div className="flex items-center gap-1.5">
                              <Icon size={13} className={isChecked ? "text-blue-600" : "text-slate-400"} />
                              <span className={clsx("text-xs font-bold leading-tight truncate", isChecked ? "text-slate-900" : "text-slate-500")}>
                                {engine.name}
                              </span>
                            </div>
                            <span className="text-[10px] font-mono text-slate-400 bg-slate-100 px-1.5 py-0.2 rounded border border-slate-200/50 shrink-0">
                              {engine.category}
                            </span>
                          </div>
                          <p className="text-[11px] text-slate-500 leading-snug line-clamp-2">
                            {engine.desc}
                          </p>
                        </div>
                      </div>
                    );
                  })}
                </div>
              </div>
            )}
          </div>

        </div>
      </main>
    </div>
  );
}
