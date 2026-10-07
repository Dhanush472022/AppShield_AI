"use client";
import { useState, useRef } from "react";
import { useRouter } from "next/navigation";
import {
  Search, Upload, Loader2, ArrowRight, AlertCircle,
  ChevronDown, ChevronUp, Sparkles, Zap, Trees, Cpu, Flame,
  ShieldCheck, Code2, MessageSquare, UserCheck, Award,
  ImageIcon, Layers, FileText, Check, X, DownloadCloud,
  FileCode, Sliders
} from "lucide-react";
import clsx from "clsx";
import Sidebar from "@/components/Sidebar";
import Topbar from "@/components/Topbar";
import { api } from "@/lib/api";
import { NEW_SCAN } from "@/lib/messages";

const ML_MODELS = [
  {
    id: "ensemble",
    name: "Ensemble Consensus",
    tagline: "Multi-Model Soft-Voting",
    desc: "Blends LightGBM, Random Forest, XGBoost, and CatBoost with accuracy weighting for optimal reliability.",
    accuracy: "99.9%",
    badge: "Recommended",
    badgeColor: "bg-emerald-50 text-emerald-700 border-emerald-200/80",
    icon: Sparkles,
  },
  {
    id: "lightgbm",
    name: "LightGBM",
    tagline: "Gradient Boosting",
    desc: "Fast leaf-wise tree booster optimized for Android bytecode features and permission matrices.",
    accuracy: "99.9%",
    badge: "Top Benchmark",
    badgeColor: "bg-blue-50 text-blue-700 border-blue-200/80",
    icon: Zap,
  },
  {
    id: "random_forest",
    name: "Random Forest",
    tagline: "Bagged Decision Trees",
    desc: "100-tree bagged decision forest with out-of-bag validation and strong noise resistance.",
    accuracy: "99.9%",
    badge: "Balanced",
    badgeColor: "bg-teal-50 text-teal-700 border-teal-200/80",
    icon: Trees,
  },
  {
    id: "catboost",
    name: "CatBoost",
    tagline: "Categorical Booster",
    desc: "Symmetric decision trees built to resist overfitting on small or unbalanced mod APK datasets.",
    accuracy: "99.8%",
    badge: "Anti-Overfitting",
    badgeColor: "bg-amber-50 text-amber-700 border-amber-200/80",
    icon: Cpu,
  },
  {
    id: "xgboost",
    name: "XGBoost",
    tagline: "Extreme Gradient Boost",
    desc: "Second-order gradient Hessian boosting with strict L1/L2 regularization on split nodes.",
    accuracy: "99.8%",
    badge: "High Precision",
    badgeColor: "bg-purple-50 text-purple-700 border-purple-200/80",
    icon: Flame,
  },
];

const FORENSIC_ENGINES = [
  {
    key: "permission_analysis",
    name: "Permission Privilege Analysis",
    category: "OS Security",
    desc: "Audits declared & dangerous permissions (SMS, Camera, Mic, Accessibility, Install) for capability creep.",
    icon: ShieldCheck,
  },
  {
    key: "apk_static_analysis",
    name: "Static Bytecode Decompilation",
    category: "Binary Forensics",
    desc: "Decompiles DEX classes to flag mod signatures (bin.mt.plus), reflection, runtime execution, and packers.",
    icon: Code2,
  },
  {
    key: "review_analysis",
    name: "Review Sentiment & Astroturfing NLP",
    category: "Behavioral NLP",
    desc: "NLP pipeline flags bot-farm review pumps, coordinated 5-star astroturfing, and fraud complaints.",
    icon: MessageSquare,
  },
  {
    key: "developer_reputation",
    name: "Developer Credibility & Track Record",
    category: "Entity Verification",
    desc: "Audits publisher domain, account age, store verification status, and historical application releases.",
    icon: UserCheck,
  },
  {
    key: "certificate_analysis",
    name: "X.509 Cryptographic Certificate Audit",
    category: "Signing & Integrity",
    desc: "Audits APK signing certificate, SHA-256 fingerprint, debug testkeys, and validity windows.",
    icon: Award,
  },
  {
    key: "icon_similarity",
    name: "Visual Icon Clone & Phishing Check",
    category: "Computer Vision",
    desc: "OpenCV color histograms and edge descriptors detect counterfeit brand cloning of popular applications.",
    icon: ImageIcon,
  },
  {
    key: "screenshot_analysis",
    name: "Screenshot UI Frame Inspection",
    category: "Interface Auditing",
    desc: "Evaluates application promotional frames for deceptive overlays and permission spoofing.",
    icon: Layers,
  },
  {
    key: "metadata_analysis",
    name: "Metadata & Manifest Conformance",
    category: "Manifest Conformance",
    desc: "Validates target SDK, API levels, package namespace spoofing, install size anomalies, and content ratings.",
    icon: FileText,
  },
];

export default function NewScanPage() {
  const router = useRouter();
  const fileInputRef = useRef<HTMLInputElement>(null);

  // Unified Target Input
  const [inputValue, setInputValue] = useState("");
  const [file, setFile] = useState<File | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [isDragOver, setIsDragOver] = useState(false);

  // Collapsible Accordion States (Collapsed by default for a clean, professional aesthetic)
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

  // Download Progress for Direct Remote APK Streams
  const [downloadProgress, setDownloadProgress] = useState<{
    percent: number;
    message: string;
    downloadedMb?: number;
    totalMb?: number | null;
    status?: string;
  } | null>(null);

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

  // Scope Preset Handlers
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

  // Handle local file drop
  const handleDrop = (e: React.DragEvent) => {
    e.preventDefault();
    setIsDragOver(false);
    const droppedFile = e.dataTransfer.files?.[0];
    if (droppedFile) {
      if (!droppedFile.name.toLowerCase().endsWith(".apk")) {
        setError("Please drop a valid Android package file (.apk).");
        return;
      }
      if (droppedFile.size > 500 * 1024 * 1024) {
        setError(`File (${(droppedFile.size / (1024 * 1024)).toFixed(1)}MB) exceeds 500MB maximum limit.`);
        return;
      }
      setError(null);
      setFile(droppedFile);
      setInputValue("");
    }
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

      // 1. File Upload Mode
      if (file) {
        result = await api.scanApkUpload(file, selectedModel, modulesParam);
      } else if (!trimmed) {
        throw new Error(NEW_SCAN.errors.noInput);
      } else {
        // Auto-detect target format under the hood (silent & automatic)
        const isPlayStore = trimmed.includes("play.google.com") || trimmed.includes("market://") || trimmed.includes("play.app.goo.gl");
        const isUrl = trimmed.startsWith("http://") || trimmed.startsWith("https://") || trimmed.startsWith("www.");
        const isHash = trimmed.length === 64 && /^[a-fA-F0-9]+$/.test(trimmed);

        if (isHash) {
          result = await api.scanByHash(trimmed, selectedModel, modulesParam);
        } else if (isPlayStore) {
          result = await api.scanPlayUrl(trimmed, selectedModel, modulesParam);
        } else if (isUrl) {
          // Direct APK URL (mod / non-store / off-store binary)
          const trackerId = `track-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`;
          setDownloadProgress({
            percent: 5,
            message: "Connecting to remote binary server...",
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
          title="New Scan"
          subtitle="Submit any Android application link, package, or APK for multi-vector threat inspection"
        />

        <div className="px-6 lg:px-10 py-8 max-w-4xl mx-auto space-y-7">

          {/* ── HERO SCANNER BAR ────────────────────────────────────────────── */}
          <div className="space-y-3">
            <form
              onSubmit={handleScan}
              onDragOver={(e) => {
                e.preventDefault();
                setIsDragOver(true);
              }}
              onDragLeave={() => setIsDragOver(false)}
              onDrop={handleDrop}
              className={clsx(
                "relative bg-white rounded-2xl border transition-all duration-200 shadow-sm",
                isDragOver ? "border-blue-500 ring-4 ring-blue-100 bg-blue-50/20" : "border-slate-200/90 hover:border-slate-300 focus-within:border-blue-500 focus-within:ring-4 focus-within:ring-blue-100/60"
              )}
            >
              <div className="flex items-center gap-3 p-2 sm:p-2.5">
                {/* Search / Target Icon */}
                <div className="pl-3 text-slate-400 shrink-0">
                  <Search size={20} className="text-slate-400" />
                </div>

                {/* Input or Attached File Chip */}
                <div className="flex-1 min-w-0">
                  {file ? (
                    <div className="flex items-center gap-2 py-1.5 px-3 bg-slate-100 rounded-xl border border-slate-200/80 w-fit max-w-full">
                      <FileCode size={16} className="text-blue-600 shrink-0" />
                      <span className="text-xs font-semibold text-slate-900 truncate max-w-[200px] sm:max-w-md">
                        {file.name}
                      </span>
                      <span className="text-[11px] text-slate-400 font-mono">
                        ({(file.size / (1024 * 1024)).toFixed(1)} MB)
                      </span>
                      <button
                        type="button"
                        onClick={() => setFile(null)}
                        className="p-1 hover:bg-slate-200 text-slate-400 hover:text-slate-700 rounded-md transition-colors cursor-pointer"
                        title="Remove file"
                      >
                        <X size={14} />
                      </button>
                    </div>
                  ) : (
                    <input
                      type="text"
                      value={inputValue}
                      onChange={(e) => {
                        setInputValue(e.target.value);
                        setError(null);
                      }}
                      placeholder="Paste Play Store URL, direct APK link, or package name (e.g. com.whatsapp)..."
                      className="w-full h-11 text-sm text-slate-900 placeholder:text-slate-400 bg-transparent border-0 focus:outline-none focus:ring-0"
                    />
                  )}
                </div>

                {/* Actions: Upload File & Primary Submit */}
                <div className="flex items-center gap-2 shrink-0">
                  {!file && (
                    <button
                      type="button"
                      onClick={() => fileInputRef.current?.click()}
                      className="h-10 px-3.5 rounded-xl border border-slate-200/90 hover:border-slate-300 hover:bg-slate-50 text-slate-700 text-xs font-semibold flex items-center gap-1.5 transition-all cursor-pointer"
                      title="Upload Android .apk file"
                    >
                      <Upload size={14} className="text-slate-500" />
                      <span className="hidden sm:inline">Upload APK</span>
                    </button>
                  )}

                  <button
                    type="submit"
                    disabled={loading || (!inputValue.trim() && !file)}
                    className="h-10 px-5 rounded-xl bg-slate-900 hover:bg-slate-800 text-white text-xs font-semibold transition-all flex items-center justify-center gap-2 cursor-pointer disabled:opacity-40 disabled:cursor-not-allowed shadow-xs active:scale-[0.98]"
                  >
                    {loading ? (
                      <>
                        <Loader2 size={15} className="animate-spin text-blue-400" />
                        <span>Analyzing...</span>
                      </>
                    ) : (
                      <>
                        <span>Scan</span>
                        <ArrowRight size={14} />
                      </>
                    )}
                  </button>
                </div>
              </div>

              {/* Hidden File Input */}
              <input
                ref={fileInputRef}
                type="file"
                accept=".apk"
                className="hidden"
                onChange={(e) => {
                  const selected = e.target.files?.[0] ?? null;
                  if (selected && selected.size > 500 * 1024 * 1024) {
                    setError(`File (${(selected.size / (1024 * 1024)).toFixed(1)}MB) exceeds 500MB limit.`);
                    setFile(null);
                    return;
                  }
                  setError(null);
                  setFile(selected);
                  setInputValue("");
                }}
              />
            </form>

            {/* Quick Samples Under Omnibar */}
            <div className="flex flex-wrap items-center justify-between gap-2 px-1 text-[11px] text-slate-400 font-sans">
              <div className="flex items-center gap-1.5">
                <span>Samples:</span>
                <button
                  type="button"
                  onClick={() => {
                    setFile(null);
                    setInputValue("https://play.google.com/store/apps/details?id=com.spotify.music");
                  }}
                  className="text-slate-600 hover:text-slate-900 font-medium hover:underline cursor-pointer"
                >
                  Spotify
                </button>
                <span>•</span>
                <button
                  type="button"
                  onClick={() => {
                    setFile(null);
                    setInputValue("com.whatsapp");
                  }}
                  className="text-slate-600 hover:text-slate-900 font-medium hover:underline cursor-pointer"
                >
                  WhatsApp
                </button>
                <span>•</span>
                <button
                  type="button"
                  onClick={() => {
                    setFile(null);
                    setInputValue("https://example.com/builds/gbwhatsapp-pro.apk");
                  }}
                  className="text-slate-600 hover:text-slate-900 font-medium hover:underline cursor-pointer"
                >
                  GBWhatsApp Mod
                </button>
              </div>

              <span className="hidden sm:inline text-slate-400">
                You can also drag & drop any .apk file directly above
              </span>
            </div>

            {/* Error Message */}
            {error && (
              <div className="bg-rose-50 border border-rose-200 text-rose-700 rounded-xl p-3.5 flex items-center gap-2.5 text-xs font-medium">
                <AlertCircle size={15} className="shrink-0 text-rose-600" />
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
                <div className="w-full h-1.5 bg-slate-200 rounded-full overflow-hidden">
                  <div
                    className="h-full bg-blue-600 rounded-full transition-all duration-300"
                    style={{ width: `${Math.max(downloadProgress.percent, 8)}%` }}
                  />
                </div>
                {downloadProgress.downloadedMb !== undefined && (
                  <div className="text-[11px] text-slate-500 font-mono flex items-center justify-between">
                    <span>Downloaded: {downloadProgress.downloadedMb} MB</span>
                    <span>{downloadProgress.totalMb ? `Total: ${downloadProgress.totalMb} MB` : "Zero-Persistence Sandbox"}</span>
                  </div>
                )}
              </div>
            )}
          </div>

          {/* ── COLLAPSIBLE SECTION 1: Machine Learning Model ───────────────── */}
          <div className="bg-white border border-slate-200/90 rounded-2xl shadow-xs overflow-hidden transition-all">
            <button
              type="button"
              onClick={() => setIsModelExpanded(!isModelExpanded)}
              className="w-full px-5 py-3.5 flex items-center justify-between hover:bg-slate-50/60 transition-colors cursor-pointer text-left select-none"
            >
              <div className="flex items-center gap-3">
                <div className="w-8 h-8 rounded-lg bg-slate-100 flex items-center justify-center text-slate-700 shrink-0">
                  <Cpu size={16} />
                </div>
                <div>
                  <div className="flex items-center gap-2">
                    <span className="text-xs font-bold text-slate-900">Machine Learning Classifier</span>
                    <span className="text-[11px] font-semibold text-emerald-700 bg-emerald-50 px-2 py-0.2 rounded-full border border-emerald-200/70 font-mono">
                      {activeModelObj.name} ({activeModelObj.accuracy})
                    </span>
                  </div>
                  <p className="text-[11px] text-slate-500 mt-0.5">
                    {selectedModel === "ensemble"
                      ? "Ensemble consensus enabled — combines 4 classifiers for maximum accuracy"
                      : `Using ${activeModelObj.name} for individual inference`}
                  </p>
                </div>
              </div>

              <div className="flex items-center gap-1.5 text-xs text-slate-500 font-medium shrink-0">
                <span className="text-[11px] text-slate-400 hidden sm:inline">
                  {isModelExpanded ? "Collapse" : "Change Model"}
                </span>
                <div className="w-6 h-6 rounded-md hover:bg-slate-200/60 flex items-center justify-center transition-colors">
                  {isModelExpanded ? <ChevronUp size={15} /> : <ChevronDown size={15} />}
                </div>
              </div>
            </button>

            {/* Expanded Content */}
            {isModelExpanded && (
              <div className="px-5 pb-5 pt-2 border-t border-slate-100 space-y-3">
                <div className="flex items-center justify-between text-[11px] text-slate-500">
                  <span>Select an individual model to inspect or evaluate its specific predictions:</span>
                  {selectedModel !== "ensemble" && (
                    <button
                      type="button"
                      onClick={() => setSelectedModel("ensemble")}
                      className="text-blue-600 hover:underline font-semibold cursor-pointer"
                    >
                      Reset to Ensemble (Default)
                    </button>
                  )}
                </div>

                <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2.5">
                  {ML_MODELS.map((model) => {
                    const isSelected = selectedModel === model.id;
                    const Icon = model.icon;
                    return (
                      <div
                        key={model.id}
                        onClick={() => setSelectedModel(model.id)}
                        className={clsx(
                          "p-3.5 rounded-xl border transition-all cursor-pointer select-none flex flex-col justify-between gap-2.5",
                          isSelected
                            ? "bg-slate-900 text-white border-slate-900 shadow-xs"
                            : "bg-white border-slate-200/90 hover:border-slate-300 hover:bg-slate-50/50 text-slate-800"
                        )}
                      >
                        <div className="space-y-1">
                          <div className="flex items-center justify-between gap-2">
                            <div className="flex items-center gap-2">
                              <Icon size={14} className={isSelected ? "text-blue-400" : "text-slate-500"} />
                              <span className="text-xs font-bold leading-tight">
                                {model.name}
                              </span>
                            </div>
                            <span
                              className={clsx(
                                "text-[10px] font-mono font-bold px-1.5 py-0.2 rounded border",
                                isSelected ? "bg-slate-800 text-slate-200 border-slate-700" : model.badgeColor
                              )}
                            >
                              {model.accuracy}
                            </span>
                          </div>
                          <p className={clsx("text-[11px] leading-relaxed line-clamp-2", isSelected ? "text-slate-300" : "text-slate-500")}>
                            {model.desc}
                          </p>
                        </div>

                        <div className={clsx("flex items-center justify-between pt-1 border-t text-[10px] font-mono", isSelected ? "border-slate-800 text-slate-400" : "border-slate-100 text-slate-400")}>
                          <span>{model.tagline}</span>
                          {isSelected && (
                            <span className="text-blue-400 font-bold flex items-center gap-1">
                              <Check size={11} strokeWidth={3} />
                              <span>Active</span>
                            </span>
                          )}
                        </div>
                      </div>
                    );
                  })}
                </div>
              </div>
            )}
          </div>

          {/* ── COLLAPSIBLE SECTION 2: Forensic Scope & Engines ─────────────── */}
          <div className="bg-white border border-slate-200/90 rounded-2xl shadow-xs overflow-hidden transition-all">
            <button
              type="button"
              onClick={() => setIsScopeExpanded(!isScopeExpanded)}
              className="w-full px-5 py-3.5 flex items-center justify-between hover:bg-slate-50/60 transition-colors cursor-pointer text-left select-none"
            >
              <div className="flex items-center gap-3">
                <div className="w-8 h-8 rounded-lg bg-slate-100 flex items-center justify-center text-slate-700 shrink-0">
                  <Sliders size={16} />
                </div>
                <div>
                  <div className="flex items-center gap-2">
                    <span className="text-xs font-bold text-slate-900">Forensic Scan Scope</span>
                    <span className={clsx(
                      "text-[11px] font-semibold px-2 py-0.2 rounded-full border font-mono",
                      isAllModulesActive
                        ? "text-slate-700 bg-slate-100 border-slate-200/80"
                        : "text-blue-700 bg-blue-50 border-blue-200/80"
                    )}>
                      {activeModuleCount} of {FORENSIC_ENGINES.length} Engines Active
                    </span>
                  </div>
                  <p className="text-[11px] text-slate-500 mt-0.5">
                    {isAllModulesActive
                      ? "Full multi-vector audit (all 8 forensic engines enabled by default)"
                      : "Custom audit scope active — unselected engines will be bypassed"}
                  </p>
                </div>
              </div>

              <div className="flex items-center gap-1.5 text-xs text-slate-500 font-medium shrink-0">
                <span className="text-[11px] text-slate-400 hidden sm:inline">
                  {isScopeExpanded ? "Collapse" : "Customize Scope"}
                </span>
                <div className="w-6 h-6 rounded-md hover:bg-slate-200/60 flex items-center justify-center transition-colors">
                  {isScopeExpanded ? <ChevronUp size={15} /> : <ChevronDown size={15} />}
                </div>
              </div>
            </button>

            {/* Expanded Content */}
            {isScopeExpanded && (
              <div className="px-5 pb-5 pt-2 border-t border-slate-100 space-y-3.5">
                {/* Presets Row */}
                <div className="flex flex-wrap items-center justify-between gap-2 pb-2 border-b border-slate-100">
                  <div className="flex flex-wrap items-center gap-1.5 text-xs">
                    <span className="text-[11px] text-slate-400 mr-1">Presets:</span>
                    <button
                      type="button"
                      onClick={selectAllModules}
                      className={clsx(
                        "px-2.5 py-1 rounded-lg text-[11px] font-semibold transition-colors cursor-pointer border",
                        isAllModulesActive ? "bg-slate-900 text-white border-slate-900" : "bg-slate-100 text-slate-700 border-slate-200/80 hover:bg-slate-200"
                      )}
                    >
                      All Engines
                    </button>
                    <button
                      type="button"
                      onClick={() => selectPreset(["permission_analysis"])}
                      className={clsx(
                        "px-2.5 py-1 rounded-lg text-[11px] font-semibold transition-colors cursor-pointer border",
                        activeModuleCount === 1 && enabledModules.permission_analysis
                          ? "bg-slate-900 text-white border-slate-900"
                          : "bg-slate-100 text-slate-700 border-slate-200/80 hover:bg-slate-200"
                      )}
                    >
                      Permissions Only
                    </button>
                    <button
                      type="button"
                      onClick={() => selectPreset(["apk_static_analysis"])}
                      className={clsx(
                        "px-2.5 py-1 rounded-lg text-[11px] font-semibold transition-colors cursor-pointer border",
                        activeModuleCount === 1 && enabledModules.apk_static_analysis
                          ? "bg-slate-900 text-white border-slate-900"
                          : "bg-slate-100 text-slate-700 border-slate-200/80 hover:bg-slate-200"
                      )}
                    >
                      Bytecode Only
                    </button>
                    <button
                      type="button"
                      onClick={() => selectPreset(["permission_analysis", "apk_static_analysis", "certificate_analysis"])}
                      className="px-2.5 py-1 rounded-lg text-[11px] font-semibold transition-colors cursor-pointer border bg-slate-100 text-slate-700 border-slate-200/80 hover:bg-slate-200"
                    >
                      Core Binary Integrity
                    </button>
                  </div>

                  <span className="text-[11px] font-mono text-slate-400">
                    {activeModuleCount} of {FORENSIC_ENGINES.length} Enabled
                  </span>
                </div>

                {/* 8 Engine Toggle Grid */}
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                  {FORENSIC_ENGINES.map((engine) => {
                    const isChecked = Boolean(enabledModules[engine.key]);
                    const Icon = engine.icon;
                    return (
                      <div
                        key={engine.key}
                        onClick={() => toggleModule(engine.key)}
                        className={clsx(
                          "p-3 rounded-xl border transition-all cursor-pointer select-none flex items-start gap-3",
                          isChecked
                            ? "bg-white border-slate-300 shadow-2xs hover:border-slate-400"
                            : "bg-slate-50/60 border-slate-200/60 opacity-60 hover:opacity-85"
                        )}
                      >
                        <div
                          className={clsx(
                            "w-4 h-4 rounded mt-0.5 flex items-center justify-center shrink-0 transition-colors",
                            isChecked ? "bg-slate-900 text-white" : "border border-slate-300 bg-white"
                          )}
                        >
                          {isChecked && <Check size={11} strokeWidth={3} />}
                        </div>

                        <div className="flex-1 min-w-0">
                          <div className="flex items-center justify-between gap-1 mb-0.5">
                            <div className="flex items-center gap-1.5">
                              <Icon size={13} className={isChecked ? "text-slate-800" : "text-slate-400"} />
                              <span className={clsx("text-xs font-bold truncate", isChecked ? "text-slate-900" : "text-slate-500")}>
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
