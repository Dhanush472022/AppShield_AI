"use client";
import React, { useState, useRef } from "react";
import { useRouter } from "next/navigation";
import {
  Search,
  Upload,
  Loader2,
  ArrowRight,
  AlertCircle,
  Package,
  Shield,
  Zap,
  SlidersHorizontal,
  Layers,
  Cpu,
  ShieldCheck,
  Code2,
  MessageSquare,
  UserCheck,
  Award,
  ImageIcon,
  FileText,
  Check,
  X,
  DownloadCloud,
  FileCode,
  Trash2,
  LucideIcon,
} from "lucide-react";
import clsx from "clsx";
import Topbar from "@/components/Topbar";
import { api, getCurrentScopedEmail, persistScanResult } from "@/lib/api";

type ScanScopeMode = "full" | "quick" | "custom";

interface ForensicEngineConfig {
  key: string;
  name: string;
  desc: string;
  icon: LucideIcon;
}

const FORENSIC_ENGINES: ForensicEngineConfig[] = [
  {
    key: "permission_analysis",
    name: "Permission Analysis",
    desc: "App permissions & privilege risks",
    icon: ShieldCheck,
  },
  {
    key: "apk_static_analysis",
    name: "Bytecode Decompilation",
    desc: "DEX analysis & suspicious APIs",
    icon: Code2,
  },
  {
    key: "review_analysis",
    name: "Review & Sentiment NLP",
    desc: "Fraud reviews & astroturfing",
    icon: MessageSquare,
  },
  {
    key: "developer_reputation",
    name: "Developer Credibility",
    desc: "Publisher & domain reputation",
    icon: UserCheck,
  },
  {
    key: "certificate_analysis",
    name: "X.509 Certificate Audit",
    desc: "APK signing & certificate integrity",
    icon: Award,
  },
  {
    key: "icon_similarity",
    name: "Visual Icon & Phishing Check",
    desc: "Icon similarity & brand cloning",
    icon: ImageIcon,
  },
  {
    key: "screenshot_analysis",
    name: "Screenshot UI Inspection",
    desc: "UI content & deceptive overlays",
    icon: Layers,
  },
  {
    key: "metadata_analysis",
    name: "Metadata & Manifest Audit",
    desc: "Package metadata & manifest risks",
    icon: FileText,
  },
];

const QUICK_ENGINES = [
  "permission_analysis",
  "apk_static_analysis",
  "certificate_analysis",
  "metadata_analysis",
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

  // Scan Scope Mode (Default: Full Security Scan)
  const [scanMode, setScanMode] = useState<ScanScopeMode>("full");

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

  // Handle Scan Scope Mode Selection
  const handleSelectScopeMode = (mode: ScanScopeMode) => {
    setScanMode(mode);
    if (mode === "full") {
      const all: Record<string, boolean> = {};
      FORENSIC_ENGINES.forEach((e) => (all[e.key] = true));
      setEnabledModules(all);
    } else if (mode === "quick") {
      const quick: Record<string, boolean> = {};
      FORENSIC_ENGINES.forEach((e) => {
        quick[e.key] = QUICK_ENGINES.includes(e.key);
      });
      setEnabledModules(quick);
    }
  };

  // Toggle single module in custom mode
  const toggleModule = (key: string) => {
    setEnabledModules((prev) => {
      const next = { ...prev, [key]: !prev[key] };
      setScanMode("custom");
      return next;
    });
  };

  const selectAllModules = () => {
    const all: Record<string, boolean> = {};
    FORENSIC_ENGINES.forEach((e) => (all[e.key] = true));
    setEnabledModules(all);
    setScanMode("custom");
  };

  const clearAllModules = () => {
    const none: Record<string, boolean> = {};
    FORENSIC_ENGINES.forEach((e) => (none[e.key] = false));
    setEnabledModules(none);
    setScanMode("custom");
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
        setError(
          `File (${(droppedFile.size / (1024 * 1024)).toFixed(1)}MB) exceeds 500MB maximum limit.`
        );
        return;
      }
      setError(null);
      setFile(droppedFile);
      setInputValue("");
    }
  };

  async function handleScan(e?: React.FormEvent) {
    if (e) e.preventDefault();
    if (activeModuleCount === 0) {
      setError("Please enable at least one forensic inspection engine before scanning.");
      return;
    }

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
      const modulesParam =
        activeKeysList.length === FORENSIC_ENGINES.length
          ? "all"
          : activeKeysList.join(",");

      // Active model is strictly Random Forest
      const selectedModel = "random_forest";

      // 1. File Upload Mode
      if (file) {
        result = await api.scanApkUpload(file, selectedModel, modulesParam);
      } else if (!trimmed) {
        throw new Error("Please provide valid input for your selected scan type.");
      } else {
        // Auto-detect target format
        const isPlayStore =
          trimmed.includes("play.google.com") ||
          trimmed.includes("market://") ||
          trimmed.includes("play.app.goo.gl");
        const isUrl =
          trimmed.startsWith("http://") ||
          trimmed.startsWith("https://") ||
          trimmed.startsWith("www.");
        const isHash = trimmed.length === 64 && /^[a-fA-F0-9]+$/.test(trimmed);

        if (isHash) {
          result = await api.scanByHash(trimmed, selectedModel, modulesParam);
        } else if (isPlayStore) {
          result = await api.scanPlayUrl(trimmed, selectedModel, modulesParam);
        } else if (isUrl) {
          // Direct APK URL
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
            result = await api.scanApkUrl(
              trimmed,
              selectedModel,
              trackerId,
              modulesParam
            );
          } finally {
            if (pollTimer) clearInterval(pollTimer);
          }
        } else {
          // Package identifier
          result = await api.scanPackageName(trimmed, selectedModel, modulesParam);
        }
      }

      if (result) {
        const currentUserEmail = (
          api.adminEmail() || getCurrentScopedEmail()
        ).toLowerCase();
        if (!result.user_email && currentUserEmail) {
          result.user_email = currentUserEmail;
          result.scanned_by = currentUserEmail;
        }
        persistScanResult(result, currentUserEmail);
      }

      if (result?.scan_id) {
        router.push(`/dashboard?scan_id=${result.scan_id}`);
      } else {
        router.push("/dashboard");
      }
    } catch (e: any) {
      setError(e.message || "Scan failed.");
    } finally {
      if (pollTimer) clearInterval(pollTimer);
      setLoading(false);
      setDownloadProgress(null);
    }
  }

  return (
    <div className="flex-1 flex flex-col min-w-0 h-screen overflow-y-auto overflow-x-hidden">
      <Topbar
        title="New Scan"
        subtitle="Submit any Android application link, package, or APK for multi-vector threat inspection"
      />

      <div className="px-4 sm:px-6 lg:px-8 py-6 max-w-5xl mx-auto w-full space-y-5">
        {/* ── CARD 1: NEW APPLICATION SCAN ───────────────────────────────── */}
        <div className="bg-white rounded-2xl border border-slate-200/90 p-5 sm:p-6 shadow-sm space-y-4">
          {/* Header */}
          <div className="flex items-center justify-between gap-4">
            <div className="flex items-center gap-3.5">
              <div className="w-11 h-11 rounded-xl bg-blue-50 border border-blue-100 flex items-center justify-center text-blue-600 shrink-0">
                <Package size={22} className="text-blue-600" />
              </div>
              <div>
                <h1 className="text-base sm:text-lg font-bold text-slate-900 tracking-tight">
                  New Application Scan
                </h1>
                <p className="text-xs sm:text-sm text-slate-500 mt-0.5">
                  Analyze an Android application for security threats using multi-vector forensic inspection
                </p>
              </div>
            </div>

            <div className="shrink-0">
              <span className="inline-flex items-center gap-1.5 px-3 py-1 rounded-full text-xs font-semibold text-emerald-700 bg-emerald-50 border border-emerald-200/80 select-none">
                <Check size={12} strokeWidth={2.5} className="text-emerald-600" />
                <span>Engine Ready</span>
              </span>
            </div>
          </div>

          {/* Unified Input Omnibar */}
          <form
            onSubmit={handleScan}
            onDragOver={(e) => {
              e.preventDefault();
              setIsDragOver(true);
            }}
            onDragLeave={() => setIsDragOver(false)}
            onDrop={handleDrop}
            className={clsx(
              "relative bg-white rounded-xl border transition-all duration-200 shadow-sm",
              isDragOver
                ? "border-blue-500 ring-4 ring-blue-100 bg-blue-50/20"
                : "border-slate-200/90 hover:border-slate-300 focus-within:border-blue-500 focus-within:ring-2 focus-within:ring-blue-100/80"
            )}
          >
            <div className="flex items-center gap-2 p-1.5 sm:p-2">
              <div className="pl-2.5 text-slate-400 shrink-0">
                <Search size={18} className="text-slate-400" />
              </div>

              <div className="flex-1 min-w-0">
                {file ? (
                  <div className="flex items-center gap-2 py-1 px-2.5 bg-slate-100 rounded-lg border border-slate-200/80 w-fit max-w-full">
                    <FileCode size={15} className="text-blue-600 shrink-0" />
                    <span className="text-xs font-semibold text-slate-900 truncate max-w-[200px] sm:max-w-md">
                      {file.name}
                    </span>
                    <span className="text-[11px] text-slate-500 font-mono">
                      ({(file.size / (1024 * 1024)).toFixed(1)} MB)
                    </span>
                    <button
                      type="button"
                      onClick={() => {
                        setFile(null);
                        if (fileInputRef.current) fileInputRef.current.value = "";
                      }}
                      className="p-1 hover:bg-slate-200 text-slate-400 hover:text-slate-700 rounded transition-colors cursor-pointer"
                      title="Remove file"
                    >
                      <X size={13} />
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
                    className="w-full h-10 text-xs sm:text-sm text-slate-900 placeholder:text-slate-400 bg-transparent border-0 focus:outline-none focus:ring-0"
                  />
                )}
              </div>

              {/* Action Buttons inside Omnibar */}
              <div className="flex items-center gap-2 shrink-0">
                {!file && (
                  <button
                    type="button"
                    onClick={() => fileInputRef.current?.click()}
                    className="h-9 px-3 rounded-lg border-l border-slate-200 text-slate-700 hover:text-slate-900 hover:bg-slate-50 text-xs font-semibold flex items-center gap-1.5 transition-colors cursor-pointer"
                    title="Upload Android .apk file"
                  >
                    <Upload size={14} className="text-slate-500" />
                    <span className="hidden sm:inline">Upload APK</span>
                  </button>
                )}

                <button
                  type="submit"
                  disabled={
                    loading || (!inputValue.trim() && !file) || activeModuleCount === 0
                  }
                  className="h-9 px-4 sm:px-5 rounded-lg bg-blue-600 hover:bg-blue-700 text-white text-xs font-semibold transition-all flex items-center justify-center gap-1.5 cursor-pointer disabled:opacity-40 disabled:cursor-not-allowed shadow-sm active:scale-[0.98]"
                >
                  {loading ? (
                    <>
                      <Loader2 size={14} className="animate-spin text-white" />
                      <span>Scanning...</span>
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
                  setError(
                    `File (${(selected.size / (1024 * 1024)).toFixed(1)}MB) exceeds 500MB limit.`
                  );
                  setFile(null);
                  if (fileInputRef.current) fileInputRef.current.value = "";
                  return;
                }
                setError(null);
                setFile(selected);
                setInputValue("");
              }}
            />
          </form>

          {/* Quick Samples Under Omnibar */}
          <div className="flex flex-wrap items-center justify-between gap-3 text-xs text-slate-400 pt-0.5">
            <div className="flex items-center gap-1.5 text-xs text-slate-500">
              <span className="text-slate-400 font-medium">Try:</span>
              <button
                type="button"
                onClick={() => {
                  setFile(null);
                  if (fileInputRef.current) fileInputRef.current.value = "";
                  setInputValue(
                    "https://play.google.com/store/apps/details?id=com.spotify.music"
                  );
                }}
                className="font-medium text-slate-700 hover:text-blue-600 hover:underline cursor-pointer transition-colors"
              >
                Spotify
              </button>
              <span>•</span>
              <button
                type="button"
                onClick={() => {
                  setFile(null);
                  if (fileInputRef.current) fileInputRef.current.value = "";
                  setInputValue("com.whatsapp");
                }}
                className="font-medium text-slate-700 hover:text-blue-600 hover:underline cursor-pointer transition-colors"
              >
                WhatsApp
              </button>
              <span>•</span>
              <button
                type="button"
                onClick={() => {
                  setFile(null);
                  if (fileInputRef.current) fileInputRef.current.value = "";
                  setInputValue("https://example.com/builds/gbwhatsapp-pro.apk");
                }}
                className="font-medium text-slate-700 hover:text-blue-600 hover:underline cursor-pointer transition-colors"
              >
                GBWhatsApp Mod
              </button>
            </div>

            <div className="flex items-center gap-2 text-xs text-slate-400">
              <span>Supports .apk files</span>
              <span>|</span>
              <span>Drag & drop an APK anywhere in this area</span>
            </div>
          </div>

          {/* Error Message */}
          {error && (
            <div className="bg-rose-50 border border-rose-200 text-rose-700 rounded-xl p-3 flex items-center gap-2.5 text-xs font-medium">
              <AlertCircle size={15} className="shrink-0 text-rose-600" />
              <span>{error}</span>
            </div>
          )}

          {/* Real-time Streaming Download Progress */}
          {loading && downloadProgress && (
            <div className="p-3.5 rounded-xl border border-blue-200 bg-blue-50/70 flex flex-col gap-2">
              <div className="flex items-center justify-between text-xs font-semibold text-slate-800">
                <div className="flex items-center gap-2">
                  <DownloadCloud size={15} className="text-blue-600 animate-bounce" />
                  <span>{downloadProgress.message}</span>
                </div>
                <span className="font-mono text-blue-700 font-bold">
                  {downloadProgress.percent}%
                </span>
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
                  <span>
                    {downloadProgress.totalMb
                      ? `Total: ${downloadProgress.totalMb} MB`
                      : "Zero-Persistence Sandbox"}
                  </span>
                </div>
              )}
            </div>
          )}
        </div>

        {/* ── CARD 2: FORENSIC SCAN SCOPE ─────────────────────────────────── */}
        <div className="bg-white rounded-2xl border border-slate-200/90 p-5 sm:p-6 shadow-sm space-y-4">
          {/* Header */}
          <div className="flex items-center justify-between gap-4">
            <div className="flex items-center gap-3.5">
              <div className="w-10 h-10 rounded-xl bg-blue-50 border border-blue-100 flex items-center justify-center text-blue-600 shrink-0">
                <SlidersHorizontal size={20} className="text-blue-600" />
              </div>
              <div>
                <h2 className="text-base font-bold text-slate-900 tracking-tight">
                  Forensic Scan Scope
                </h2>
                <p className="text-xs sm:text-sm text-slate-500 mt-0.5">
                  Choose how thoroughly AppShield analyzes the application.
                </p>
              </div>
            </div>

            <div className="shrink-0">
              <span className="inline-flex items-center gap-1.5 px-3 py-1 rounded-lg text-xs font-semibold text-slate-700 bg-slate-100 border border-slate-200/80 font-mono select-none">
                <Layers size={13} className="text-slate-500" />
                <span>
                  {activeModuleCount} of {FORENSIC_ENGINES.length} Engines Enabled
                </span>
              </span>
            </div>
          </div>

          {/* 3 Selectable Scan Modes */}
          <div className="grid grid-cols-1 md:grid-cols-3 gap-3.5">
            {/* 1. Full Security Scan */}
            <div
              onClick={() => handleSelectScopeMode("full")}
              className={clsx(
                "p-4 rounded-xl border transition-all cursor-pointer select-none flex flex-col justify-between gap-2.5",
                scanMode === "full"
                  ? "border-blue-500 bg-blue-50/20 ring-1 ring-blue-500/20 shadow-sm"
                  : "border-slate-200 hover:border-slate-300 hover:bg-slate-50/40 bg-white"
              )}
            >
              <div className="flex items-start justify-between gap-2">
                <div
                  className={clsx(
                    "w-8 h-8 rounded-lg flex items-center justify-center shrink-0",
                    scanMode === "full"
                      ? "bg-blue-100 text-blue-700"
                      : "bg-slate-100 text-slate-600"
                  )}
                >
                  <Shield size={17} />
                </div>
                <div
                  className={clsx(
                    "w-4 h-4 rounded-full border flex items-center justify-center shrink-0 mt-0.5",
                    scanMode === "full" ? "border-blue-600" : "border-slate-300"
                  )}
                >
                  {scanMode === "full" && (
                    <div className="w-2 h-2 rounded-full bg-blue-600" />
                  )}
                </div>
              </div>
              <div>
                <h3 className="text-xs sm:text-sm font-bold text-slate-900">
                  Full Security Scan
                </h3>
                <p className="text-xs text-slate-500 leading-relaxed mt-1">
                  Run all 8 forensic inspection engines for maximum detection coverage.
                </p>
              </div>
            </div>

            {/* 2. Quick Security Scan */}
            <div
              onClick={() => handleSelectScopeMode("quick")}
              className={clsx(
                "p-4 rounded-xl border transition-all cursor-pointer select-none flex flex-col justify-between gap-2.5",
                scanMode === "quick"
                  ? "border-blue-500 bg-blue-50/20 ring-1 ring-blue-500/20 shadow-sm"
                  : "border-slate-200 hover:border-slate-300 hover:bg-slate-50/40 bg-white"
              )}
            >
              <div className="flex items-start justify-between gap-2">
                <div
                  className={clsx(
                    "w-8 h-8 rounded-lg flex items-center justify-center shrink-0",
                    scanMode === "quick"
                      ? "bg-blue-100 text-blue-700"
                      : "bg-slate-100 text-slate-600"
                  )}
                >
                  <Zap size={17} />
                </div>
                <div
                  className={clsx(
                    "w-4 h-4 rounded-full border flex items-center justify-center shrink-0 mt-0.5",
                    scanMode === "quick" ? "border-blue-600" : "border-slate-300"
                  )}
                >
                  {scanMode === "quick" && (
                    <div className="w-2 h-2 rounded-full bg-blue-600" />
                  )}
                </div>
              </div>
              <div>
                <h3 className="text-xs sm:text-sm font-bold text-slate-900">
                  Quick Security Scan
                </h3>
                <p className="text-xs text-slate-500 leading-relaxed mt-1">
                  Run 4 essential engines for a faster threat assessment.
                </p>
              </div>
            </div>

            {/* 3. Custom Security Scan */}
            <div
              onClick={() => handleSelectScopeMode("custom")}
              className={clsx(
                "p-4 rounded-xl border transition-all cursor-pointer select-none flex flex-col justify-between gap-2.5",
                scanMode === "custom"
                  ? "border-blue-500 bg-blue-50/20 ring-1 ring-blue-500/20 shadow-sm"
                  : "border-slate-200 hover:border-slate-300 hover:bg-slate-50/40 bg-white"
              )}
            >
              <div className="flex items-start justify-between gap-2">
                <div
                  className={clsx(
                    "w-8 h-8 rounded-lg flex items-center justify-center shrink-0",
                    scanMode === "custom"
                      ? "bg-blue-100 text-blue-700"
                      : "bg-slate-100 text-slate-600"
                  )}
                >
                  <SlidersHorizontal size={17} />
                </div>
                <div
                  className={clsx(
                    "w-4 h-4 rounded-full border flex items-center justify-center shrink-0 mt-0.5",
                    scanMode === "custom" ? "border-blue-600" : "border-slate-300"
                  )}
                >
                  {scanMode === "custom" && (
                    <div className="w-2 h-2 rounded-full bg-blue-600" />
                  )}
                </div>
              </div>
              <div>
                <h3 className="text-xs sm:text-sm font-bold text-slate-900">
                  Custom Security Scan
                </h3>
                <p className="text-xs text-slate-500 leading-relaxed mt-1">
                  Choose individual forensic engines to run based on your needs.
                </p>
              </div>
            </div>
          </div>

          {/* Detailed Inspection Engines Grid (Expanded when Custom is active) */}
          {scanMode === "custom" && (
            <div className="mt-4 pt-4 border-t border-slate-100 space-y-3.5 animate-in fade-in duration-200">
              <div className="flex items-center justify-between">
                <div className="flex items-center gap-2 text-xs font-bold text-slate-800">
                  <Layers size={14} className="text-slate-500" />
                  <span>
                    Inspection Engines ({activeModuleCount} / {FORENSIC_ENGINES.length} Enabled)
                  </span>
                </div>
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    onClick={selectAllModules}
                    className="px-2.5 py-1 text-xs font-semibold text-slate-700 hover:text-slate-900 bg-white hover:bg-slate-50 border border-slate-200 rounded-md transition-colors flex items-center gap-1 cursor-pointer"
                  >
                    <Check size={12} className="text-slate-600" />
                    <span>Select All</span>
                  </button>
                  <button
                    type="button"
                    onClick={clearAllModules}
                    className="px-2.5 py-1 text-xs font-semibold text-slate-700 hover:text-slate-900 bg-white hover:bg-slate-50 border border-slate-200 rounded-md transition-colors flex items-center gap-1 cursor-pointer"
                  >
                    <Trash2 size={12} className="text-slate-600" />
                    <span>Clear All</span>
                  </button>
                </div>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-2.5">
                {FORENSIC_ENGINES.map((engine) => {
                  const isChecked = Boolean(enabledModules[engine.key]);
                  const Icon = engine.icon;
                  return (
                    <div
                      key={engine.key}
                      onClick={() => toggleModule(engine.key)}
                      className={clsx(
                        "p-2.5 rounded-xl border transition-all cursor-pointer select-none flex items-start gap-2.5",
                        isChecked
                          ? "bg-white border-slate-300 shadow-sm hover:border-slate-400"
                          : "bg-slate-50/70 border-slate-200/70 opacity-55 hover:opacity-80"
                      )}
                    >
                      <div
                        className={clsx(
                          "w-4 h-4 rounded mt-0.5 flex items-center justify-center shrink-0 transition-colors",
                          isChecked
                            ? "bg-blue-600 text-white"
                            : "border border-slate-300 bg-white"
                        )}
                      >
                        {isChecked && <Check size={11} strokeWidth={3} />}
                      </div>

                      <div className="w-7 h-7 rounded-lg bg-slate-100 flex items-center justify-center text-slate-700 shrink-0">
                        <Icon
                          size={14}
                          className={isChecked ? "text-blue-600" : "text-slate-400"}
                        />
                      </div>

                      <div className="flex-1 min-w-0">
                        <div className="text-xs font-bold text-slate-900 truncate">
                          {engine.name}
                        </div>
                        <div className="text-[11px] text-slate-500 line-clamp-1 leading-snug">
                          {engine.desc}
                        </div>
                      </div>
                    </div>
                  );
                })}
              </div>
            </div>
          )}
        </div>

        {/* ── CARD 3: BOTTOM SUMMARY & MODEL PANEL ─────────────────────────── */}
        <div className="bg-white rounded-2xl border border-slate-200/90 p-4 sm:p-5 shadow-sm flex flex-col md:flex-row items-stretch md:items-center justify-between gap-4 divide-y md:divide-y-0 md:divide-x divide-slate-100">
          {/* Segment 1: Detection Model */}
          <div className="flex items-center gap-3.5 flex-1 min-w-0">
            <div className="w-10 h-10 rounded-xl bg-blue-50 border border-blue-100 flex items-center justify-center text-blue-600 shrink-0">
              <Cpu size={19} className="text-blue-600" />
            </div>
            <div className="min-w-0">
              <div className="flex items-center gap-2 flex-wrap">
                <span className="text-xs font-bold text-slate-900">
                  Detection Model
                </span>
                <span className="text-xs font-bold text-blue-700 bg-blue-50 border border-blue-200/80 px-2.5 py-0.5 rounded-full font-mono">
                  Random Forest
                </span>
                <span className="text-xs font-semibold text-emerald-700 flex items-center gap-1">
                  <Check size={12} strokeWidth={2.5} className="text-emerald-600" />
                  <span>Active</span>
                </span>
              </div>
              <p className="text-xs text-slate-500 mt-0.5 truncate">
                Automatic threat classification using a 150-tree Random Forest classifier.
              </p>
            </div>
          </div>

          {/* Segment 2: Forensic Scan Scope Summary */}
          <div className="flex items-center gap-3 shrink-0 pt-3 md:pt-0 md:pl-5">
            <div className="w-8 h-8 rounded-lg bg-slate-100 flex items-center justify-center text-slate-500 shrink-0">
              <Zap size={16} />
            </div>
            <div>
              <div className="text-xs font-semibold text-slate-500">
                Scan Scope
              </div>
              <div className="text-xs sm:text-sm font-bold text-slate-900 font-mono">
                {scanMode === "full"
                  ? "Full"
                  : scanMode === "quick"
                  ? "Quick"
                  : "Custom"}{" "}
                ({activeModuleCount}/{FORENSIC_ENGINES.length} Engines)
              </div>
            </div>
          </div>

          {/* Segment 3: Output */}
          <div className="flex items-center gap-3 shrink-0 pt-3 md:pt-0 md:pl-5">
            <div className="w-8 h-8 rounded-lg bg-slate-100 flex items-center justify-center text-slate-500 shrink-0">
              <Layers size={16} />
            </div>
            <div>
              <div className="text-xs font-semibold text-slate-500">
                Output
              </div>
              <div className="text-xs sm:text-sm font-bold text-slate-900">
                Threat verdict + Detailed forensic report
              </div>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
