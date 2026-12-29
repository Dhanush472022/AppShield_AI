"use client";

import React, { useState, useEffect, useMemo, useCallback, useRef, Suspense } from "react";
import { useSearchParams, useRouter } from "next/navigation";
import {
  Shield,
  Search,
  RotateCw,
  Download,
  CheckCircle2,
  AlertCircle,
  ShieldCheck,
  ChevronDown,
  Bot,
  X,
} from "lucide-react";
import {
  api,
  getCurrentScopedEmail,
  getEmailInitials,
  getStoredScans,
  isRescannablePlayStoreApp,
  persistScanResult,
  persistScansList,
} from "@/lib/api";
import { ScanResult } from "@/lib/types";
import {
  getHumanFriendlyVerdict,
  processModuleScores,
  getModelTelemetry,
  getOpenTabIdsStorage,
  saveOpenTabIdsStorage,
  sanitizeTabIds,
  ProcessedModule,
  ChatMessage,
} from "@/lib/dashboardUtils";

import dynamic from "next/dynamic";
import WorkspaceTabs from "@/components/dashboard/WorkspaceTabs";
import DossierHeroCard from "@/components/dashboard/DossierHeroCard";
import SafetyVerdictCard from "@/components/dashboard/SafetyVerdictCard";
import RocCurveCard from "@/components/dashboard/RocCurveCard";
import VisualEvidenceCard from "@/components/dashboard/VisualEvidenceCard";
import ForensicGrid from "@/components/dashboard/ForensicGrid";

const ModuleInspectorModal = dynamic(() => import("@/components/dashboard/ModuleInspectorModal"), { ssr: false });
const CopilotDock = dynamic(() => import("@/components/dashboard/CopilotDock"), { ssr: false });
const DossierReportModal = dynamic(() => import("@/components/dashboard/DossierReportModal"), { ssr: false });

// Module-level persistent cache across route transitions
let lastDashboardUserEmail: string | null = null;
let lastDashboardScans: Record<string, ScanResult> = {};
let lastDashboardOpenTabIds: string[] = [];
let lastDashboardActiveScanId: string | null = null;
let lastDashboardBenchmark: any = null;
let lastDashboardProfile: any = null;
let lastDashboardCopilotOpen: boolean = true;

function DashboardContent() {
  const router = useRouter();
  const searchParams = useSearchParams();
  const scanIdParam = searchParams.get("scan_id");
  const pkgParam = searchParams.get("pkg");

  const [mounted, setMounted] = useState<boolean>(false);

  useEffect(() => {
    setMounted(true);
  }, []);

  // Reset module-level dashboard cache immediately if active user changed while unmounted
  const tokenEmail = typeof window !== "undefined" ? (api.adminEmail() || "").trim().toLowerCase() : "";
  if (typeof window !== "undefined" && lastDashboardUserEmail !== null && tokenEmail !== lastDashboardUserEmail.trim().toLowerCase()) {
    lastDashboardUserEmail = tokenEmail || null;
    lastDashboardScans = {};
    lastDashboardOpenTabIds = [];
    lastDashboardActiveScanId = null;
    lastDashboardProfile = null;
  }

  // Dynamic Scan State initialized with in-memory cache across navigation (deterministic across SSR/CSR)
  const [scans, setScansState] = useState<Record<string, ScanResult>>(() => ({
    ...lastDashboardScans,
  }));

  const setScans = (updater: (prev: Record<string, ScanResult>) => Record<string, ScanResult>) => {
    setScansState((prev) => {
      const next = updater(prev);
      lastDashboardScans = next;
      return next;
    });
  };

  const [openTabIds, setOpenTabIdsState] = useState<string[]>(() => [
    ...lastDashboardOpenTabIds,
  ]);

  const setOpenTabIds = (tabs: string[] | ((prev: string[]) => string[])) => {
    setOpenTabIdsState((prev) => {
      const next = typeof tabs === "function" ? tabs(prev) : tabs;
      lastDashboardOpenTabIds = next;
      return next;
    });
  };

  const [activeScanId, setActiveScanIdState] = useState<string | null>(() => {
    if (scanIdParam) return scanIdParam;
    return lastDashboardActiveScanId || null;
  });

  const setActiveScanId = (id: string | null) => {
    setActiveScanIdState(id);
    lastDashboardActiveScanId = id;
  };

  const [isLoadingInitial, setIsLoadingInitial] = useState<boolean>(() => {
    return !lastDashboardActiveScanId;
  });

  const [profile, setProfile] = useState<any>(() => lastDashboardProfile || null);
  const [userMenuOpen, setUserMenuOpen] = useState<boolean>(false);
  const [viewMode, setViewMode] = useState<"simple" | "technical">("simple");
  const [copiedHash, setCopiedHash] = useState<string | null>(null);

  // Re-scan state
  const [isRescanning, setIsRescanning] = useState<boolean>(false);
  const [rescanProgress, setRescanProgress] = useState<number>(0);
  const [rescanSuccessNotice, setRescanSuccessNotice] = useState<string | null>(null);
  const [rescanErrorNotice, setRescanErrorNotice] = useState<string | null>(null);

  useEffect(() => {
    if (rescanSuccessNotice) {
      const t = setTimeout(() => setRescanSuccessNotice(null), 5000);
      return () => clearTimeout(t);
    }
  }, [rescanSuccessNotice]);

  useEffect(() => {
    if (rescanErrorNotice) {
      const t = setTimeout(() => setRescanErrorNotice(null), 7000);
      return () => clearTimeout(t);
    }
  }, [rescanErrorNotice]);

  const [isReportOpen, setIsReportOpen] = useState<boolean>(false);
  const [selectedModule, setSelectedModule] = useState<ProcessedModule | null>(null);
  const [newScanInput, setNewScanInput] = useState<string>("");
  const [isScanningBackend, setIsScanningBackend] = useState<boolean>(false);
  const [lightboxImage, setLightboxImage] = useState<string | null>(null);

  // Play Store Live Suggestions state
  const [playStoreSuggestions, setPlayStoreSuggestions] = useState<Array<{
    package_name: string;
    app_name: string;
    app_icon?: string;
    developer?: string;
    score?: number;
    play_url: string;
  }>>([]);
  const [isSearchingPlayStore, setIsSearchingPlayStore] = useState<boolean>(false);
  const [searchCompleted, setSearchCompleted] = useState<boolean>(false);
  const [showSuggestions, setShowSuggestions] = useState<boolean>(false);
  const [selectedSuggestionIndex, setSelectedSuggestionIndex] = useState<number>(-1);
  const searchContainerRef = useRef<HTMLDivElement>(null);
  const searchReqIdRef = useRef<number>(0);

  // Debounced Play Store Autocomplete Search with AbortController & stale-response guard
  useEffect(() => {
    const q = newScanInput.trim();
    const isUrl = q.startsWith("http://") || q.startsWith("https://") || q.startsWith("market://");
    const isSha = /^[a-fA-F0-9]{64}$/.test(q);
    if (!q || q.length < 2 || isUrl || isSha) {
      searchReqIdRef.current += 1;
      setPlayStoreSuggestions([]);
      setSearchCompleted(false);
      setIsSearchingPlayStore(false);
      return;
    }

    const reqId = ++searchReqIdRef.current;
    const controller = new AbortController();

    const timer = setTimeout(async () => {
      setIsSearchingPlayStore(true);
      try {
        const results = await api.searchPlayStore(q, 6, controller.signal);
        if (reqId !== searchReqIdRef.current) return;
        setPlayStoreSuggestions(results);
        setSearchCompleted(true);
        setShowSuggestions(true);
        setSelectedSuggestionIndex(results.length > 0 ? 0 : -1);
      } catch (err: any) {
        if (err?.name === "AbortError" || reqId !== searchReqIdRef.current) return;
        setPlayStoreSuggestions([]);
        setSearchCompleted(true);
      } finally {
        if (reqId === searchReqIdRef.current) {
          setIsSearchingPlayStore(false);
        }
      }
    }, 180);

    return () => {
      clearTimeout(timer);
      controller.abort();
    };
  }, [newScanInput]);

  // Click outside to dismiss suggestions
  useEffect(() => {
    const handleClickOutside = (e: MouseEvent) => {
      if (searchContainerRef.current && !searchContainerRef.current.contains(e.target as Node)) {
        setShowSuggestions(false);
      }
    };
    document.addEventListener("mousedown", handleClickOutside);
    return () => document.removeEventListener("mousedown", handleClickOutside);
  }, []);

  // Direct APK download progress state
  const [apkDownloadState, setApkDownloadState] = useState<{
    visible: boolean;
    percent: number;
    downloadedMb?: number;
    totalMb?: number;
    status: "downloading" | "analyzing" | "completed" | "error";
    message: string;
  } | null>(null);

  // Copilot State: always open by default, persists across navigation and refreshes
  const [isCopilotSidebarOpen, setIsCopilotSidebarOpen] = useState<boolean>(() => {
    return lastDashboardCopilotOpen;
  });

  useEffect(() => {
    if (typeof window !== "undefined") {
      const stored = window.localStorage.getItem("appshield_copilot_open");
      if (stored !== null) {
        setIsCopilotSidebarOpen(stored === "true");
        lastDashboardCopilotOpen = stored === "true";
      }
    }
  }, []);

  const toggleCopilotSidebar = useCallback((open?: boolean) => {
    setIsCopilotSidebarOpen((prev) => {
      const next = typeof open === "boolean" ? open : !prev;
      lastDashboardCopilotOpen = next;
      if (typeof window !== "undefined") {
        window.localStorage.setItem("appshield_copilot_open", String(next));
      }
      return next;
    });
  }, []);
  const [copilotInput, setCopilotInput] = useState<string>("");
  const [isCopilotTyping, setIsCopilotTyping] = useState<boolean>(false);
  const [copilotDownloadProgress] = useState<{
    visible: boolean;
    percent: number;
    downloadedMb?: number;
    totalMb?: number;
    status: "downloading" | "analyzing" | "completed" | "error";
    message: string;
  } | null>(null);

  const [chatMessages, setChatMessages] = useState<ChatMessage[]>([
    {
      id: "welcome-1",
      sender: "bot",
      text: "Hello! I am your AI Threat Intelligence Copilot. Select an application or upload an APK to inspect its forensic indicators.",
      timestamp: "Just now",
      suggestions: [
        "Is this app safe to install?",
        "What permissions look dangerous?",
        "Explain the risk score",
      ],
    },
  ]);

  const [liveBenchmark, setLiveBenchmark] = useState<any>(() => lastDashboardBenchmark || null);

  // Fetch benchmark results once for dynamic accuracy calibration
  useEffect(() => {
    let isMounted = true;
    api
      .getBenchmark?.()
      .then((res: any) => {
        if (!isMounted || !res || !res.results) return;
        setLiveBenchmark(res.results);
        lastDashboardBenchmark = res.results;
      })
      .catch(() => { });

    return () => {
      isMounted = false;
    };
  }, []);

  const userMenuRef = useRef<HTMLDivElement>(null);

  // Fetch Operator Profile & bind Escape / Ctrl+, / outside-click
  useEffect(() => {
    let isMounted = true;
    const syncProfile = () => {
      if (!api.isAdminAuthenticated()) {
        lastDashboardUserEmail = null;
        lastDashboardScans = {};
        lastDashboardOpenTabIds = [];
        lastDashboardActiveScanId = null;
        lastDashboardProfile = null;
        if (isMounted) {
          setProfile(null);
          setScansState({});
          setOpenTabIdsState([]);
          setActiveScanIdState(null);
        }
        return;
      }
      api
        .getCurrentUser()
        .then((res: any) => {
          if (!isMounted) return;
          if (!res) {
            setProfile(null);
            lastDashboardProfile = null;
            return;
          }
          setProfile(res);
          lastDashboardProfile = res;
          if (res.email) {
            lastDashboardUserEmail = res.email;
          }
        })
        .catch(() => { });
    };

    syncProfile();

    const handleUserChanged = () => syncProfile();
    const handleOutsideClick = (e: MouseEvent) => {
      if (userMenuRef.current && !userMenuRef.current.contains(e.target as Node)) {
        setUserMenuOpen(false);
      }
    };
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        setUserMenuOpen(false);
        setLightboxImage(null);
      } else if ((e.ctrlKey || e.metaKey) && e.key === ",") {
        e.preventDefault();
        setUserMenuOpen(false);
        router.push("/settings");
      }
    };

    window.addEventListener("appshield_user_changed", handleUserChanged);
    document.addEventListener("mousedown", handleOutsideClick);
    window.addEventListener("keydown", handleKeyDown);
    return () => {
      isMounted = false;
      window.removeEventListener("appshield_user_changed", handleUserChanged);
      document.removeEventListener("mousedown", handleOutsideClick);
      window.removeEventListener("keydown", handleKeyDown);
    };
  }, [router]);

  const adminName = useMemo(() => {
    if (profile?.fullName) return profile.fullName;
    if (profile?.full_name) return profile.full_name;
    if (profile?.username) return profile.username;
    if (!mounted && !lastDashboardProfile) return "Security Analyst";
    return api.adminFullName() || "Security Analyst";
  }, [mounted, profile]);

  const adminEmail = useMemo(() => {
    if (profile?.email) return profile.email;
    if (!mounted && !lastDashboardProfile) return "";
    return api.adminEmail() || "";
  }, [mounted, profile]);

  const adminRole = useMemo(() => {
    if (profile?.role) return profile.role;
    if (!mounted && !lastDashboardProfile) return "Admin";
    return api.adminRole() || "Admin";
  }, [mounted, profile]);

  const initials = useMemo(() => {
    return getEmailInitials(adminEmail, adminName);
  }, [adminEmail, adminName]);

  const currentActiveScanIdRef = useRef<string | null>(activeScanId);
  currentActiveScanIdRef.current = activeScanId;

  // Initialize scan target and tabs from storage (runs once per user email)
  useEffect(() => {
    const activeEmail = (profile?.email || api.adminEmail() || getCurrentScopedEmail()).trim().toLowerCase();
    const userSwitched =
      lastDashboardUserEmail !== null &&
      lastDashboardUserEmail.trim().toLowerCase() !== activeEmail;
    if (userSwitched) {
      lastDashboardScans = {};
      lastDashboardOpenTabIds = [];
      lastDashboardActiveScanId = null;
    }
    lastDashboardUserEmail = activeEmail;

    const storedScans = getStoredScans(activeEmail);
    const scanDict: Record<string, ScanResult> = {};
    storedScans.forEach((s) => {
      if (s && s.scan_id) scanDict[s.scan_id] = s;
    });

    // Strictly replace scans with this user's own stored scans (never carry over another account's prev state)
    setScans(() => ({ ...scanDict }));

    const storedTabIds = getOpenTabIdsStorage(activeEmail);
    const sanitizedTabs = sanitizeTabIds(storedTabIds, scanDict);
    if (sanitizedTabs.length > 0) {
      setOpenTabIds(sanitizedTabs);
      saveOpenTabIdsStorage(sanitizedTabs, activeEmail);
    } else if (storedScans.length > 0) {
      const initialTabs = storedScans.slice(0, 10).map((s) => s.scan_id);
      setOpenTabIds(initialTabs);
      saveOpenTabIdsStorage(initialTabs, activeEmail);
    } else {
      setOpenTabIds([]);
      saveOpenTabIdsStorage([], activeEmail);
    }

    if (!scanIdParam && (userSwitched || (activeScanId && !scanDict[activeScanId]))) {
      setActiveScanId(storedScans[0]?.scan_id || null);
      currentActiveScanIdRef.current = storedScans[0]?.scan_id || null;
    }

    if (scanIdParam) {
      setActiveScanId(scanIdParam);
      currentActiveScanIdRef.current = scanIdParam;
      if (!scanDict[scanIdParam]) {
        api
          .getScan(scanIdParam)
          .then((fetched: ScanResult) => {
            if (fetched && fetched.scan_id) {
              setScans((prev) => ({ ...prev, [fetched.scan_id]: fetched }));
              setOpenTabIds((prev) => {
                const next = [fetched.scan_id, ...prev.filter((id) => id !== fetched.scan_id)];
                saveOpenTabIdsStorage(next, activeEmail);
                return next;
              });
            }
          })
          .catch(() => { })
          .finally(() => setIsLoadingInitial(false));
      } else {
        setOpenTabIds((prev) => {
          const paramScan = scanDict[scanIdParam];
          const pPkg = (paramScan?.package_name || "").trim().toLowerCase();
          const filtered = prev.filter((id) => {
            if (id === scanIdParam) return false;
            const s = scanDict[id];
            if (!s) return true;
            const kPkg = (s.package_name || "").trim().toLowerCase();
            if (pPkg && kPkg && pPkg === kPkg) return false;
            return true;
          });
          const next = [scanIdParam, ...filtered];
          saveOpenTabIdsStorage(next, activeEmail);
          return next;
        });
        setIsLoadingInitial(false);
      }
    } else if (pkgParam) {
      const match = storedScans.find((s) => s.package_name === pkgParam);
      if (match) {
        setActiveScanId(match.scan_id);
        currentActiveScanIdRef.current = match.scan_id;
        setOpenTabIds((prev) => {
          const matchPkg = (match.package_name || "").trim().toLowerCase();
          const matchName = (match.app_name || "").trim().toLowerCase();
          const filtered = prev.filter((id) => {
            if (id === match.scan_id) return false;
            const s = scanDict[id];
            if (!s) return true;
            const kPkg = (s.package_name || "").trim().toLowerCase();
            const kName = (s.app_name || "").trim().toLowerCase();
            if (matchPkg && kPkg && matchPkg === kPkg) return false;
            if (matchName && kName && matchName === kName) return false;
            return true;
          });
          const next = [match.scan_id, ...filtered];
          saveOpenTabIdsStorage(next, activeEmail);
          return next;
        });
        setIsLoadingInitial(false);
      }
    } else if (!activeScanId && storedScans.length > 0) {
      setActiveScanId(storedScans[0].scan_id);
      currentActiveScanIdRef.current = storedScans[0].scan_id;
      setIsLoadingInitial(false);
    } else {
      setIsLoadingInitial(false);
    }

    const handleScansUpdated = () => {
      const currentStored = getStoredScans();
      setScans(() => {
        const next: Record<string, ScanResult> = {};
        currentStored.forEach((s) => {
          if (s && s.scan_id) {
            next[s.scan_id] = s;
          }
        });
        return next;
      });
    };

    window.addEventListener("appshield_scans_updated", handleScansUpdated);
    window.addEventListener("appshield_user_changed", handleScansUpdated);
    return () => {
      window.removeEventListener("appshield_scans_updated", handleScansUpdated);
      window.removeEventListener("appshield_user_changed", handleScansUpdated);
    };
  }, [profile?.email]);

  // Fast URL parameter synchronization (only if different from active tab)
  useEffect(() => {
    if (scanIdParam && scanIdParam !== currentActiveScanIdRef.current) {
      setActiveScanId(scanIdParam);
      currentActiveScanIdRef.current = scanIdParam;
      setOpenTabIds((prev) => {
        const targetScan = scans[scanIdParam];
        const tPkg = (targetScan?.package_name || "").trim().toLowerCase();
        const tName = (targetScan?.app_name || "").trim().toLowerCase();
        const filtered = prev.filter((id) => {
          if (id === scanIdParam) return false;
          const s = scans[id];
          if (!s) return true;
          const kPkg = (s.package_name || "").trim().toLowerCase();
          const kName = (s.app_name || "").trim().toLowerCase();
          if (tPkg && kPkg && tPkg === kPkg) return false;
          if (tName && kName && tName === kName) return false;
          return true;
        });
        const next = [scanIdParam, ...filtered];
        const activeEmail = (profile?.email || api.adminEmail() || getCurrentScopedEmail()).trim().toLowerCase();
        saveOpenTabIdsStorage(next, activeEmail);
        return next;
      });
    }
  }, [scanIdParam, scans, profile?.email]);

  const activeScan: ScanResult | null = useMemo(() => {
    if (!activeScanId) return null;
    return scans[activeScanId] || null;
  }, [activeScanId, scans]);

  const activeModelMeta = useMemo(() => {
    return getModelTelemetry(activeScan?.model_used, liveBenchmark);
  }, [activeScan?.model_used, liveBenchmark]);

  const humanVerdict = useMemo(() => {
    return getHumanFriendlyVerdict(activeScan);
  }, [activeScan]);

  const processedModules = useMemo(() => {
    return processModuleScores(activeScan);
  }, [activeScan]);

  const hasScreenshots = useMemo(() => {
    return Boolean(activeScan?.screenshots && activeScan.screenshots.length > 0);
  }, [activeScan?.screenshots]);

  const handleSelectTab = useCallback((tabId: string) => {
    currentActiveScanIdRef.current = tabId;
    setActiveScanId(tabId);
    if (typeof window !== "undefined") {
      window.history.replaceState(null, "", `/dashboard?scan_id=${encodeURIComponent(tabId)}`);
    }
  }, []);

  const handleCloseTab = useCallback((idToClose: string, e: React.MouseEvent) => {
    e.stopPropagation();
    const activeEmail = (profile?.email || api.adminEmail() || getCurrentScopedEmail()).trim().toLowerCase();
    const nextTabs = openTabIds.filter((id) => id !== idToClose);
    lastDashboardOpenTabIds = nextTabs;
    setOpenTabIdsState(nextTabs);
    saveOpenTabIdsStorage(nextTabs, activeEmail);

    if (activeScanId === idToClose) {
      const nextId = nextTabs.length > 0 ? nextTabs[0] : null;
      currentActiveScanIdRef.current = nextId;
      setActiveScanId(nextId);
      if (typeof window !== "undefined") {
        if (nextId) {
          window.history.replaceState(null, "", `/dashboard?scan_id=${encodeURIComponent(nextId)}`);
        } else {
          window.history.replaceState(null, "", `/dashboard`);
        }
      }
    }
  }, [activeScanId, openTabIds, profile?.email]);

  const handleCopyHash = useCallback((hash: string) => {
    if (typeof navigator !== "undefined" && navigator.clipboard) {
      navigator.clipboard.writeText(hash).then(() => {
        setCopiedHash(hash);
        setTimeout(() => setCopiedHash(null), 2500);
      });
    }
  }, []);

  // Quick Run Scan Target handler
  const handleRunScan = async (targetInput: string, uploadedFile?: File) => {
    const input = targetInput.trim();
    if (!input && !uploadedFile) return;

    setIsScanningBackend(true);
    let pollTimer: ReturnType<typeof setInterval> | null = null;
    let startedApkDownload = false;

    try {
      let resultScan: ScanResult;

      if (uploadedFile) {
        setApkDownloadState(null);
        resultScan = await api.scanApkUpload(uploadedFile);
      } else {
        const isPlayStore = input.includes("play.google.com") || input.includes("play.app.goo.gl") || input.startsWith("market://details");
        const isHttpUrl = input.startsWith("http://") || input.startsWith("https://");
        const isDirectApk = !isPlayStore && isHttpUrl;
        const isSha256 = /^[a-fA-F0-9]{64}$/.test(input);

        if (isDirectApk) {
          startedApkDownload = true;
          const trackerId = `track-${Date.now()}`;
          setApkDownloadState({
            visible: true,
            percent: 5,
            status: "downloading",
            message: "Connecting to remote APK server...",
          });

          pollTimer = setInterval(async () => {
            try {
              const prog = await api.getApkDownloadProgress(trackerId);
              if (prog && prog.percent !== undefined) {
                setApkDownloadState({
                  visible: true,
                  percent: prog.percent,
                  downloadedMb: prog.downloaded_mb,
                  totalMb: prog.total_mb,
                  status: prog.status as any,
                  message: prog.message || "Downloading binary...",
                });
                if (prog.status === "completed" || prog.status === "error") {
                  if (pollTimer) clearInterval(pollTimer);
                }
              }
            } catch { }
          }, 350);

          resultScan = await api.scanApkUrl(input, "random_forest", trackerId);
        } else if (isPlayStore) {
          resultScan = await api.scanPlayUrl(input);
        } else if (isSha256) {
          resultScan = await api.scanByHash(input);
        } else {
          // If input is an app name rather than package ID (e.g. "Candy Crush", "Hill Climb", "Subway Surfers")
          const isDottedPackage = /^[a-zA-Z][a-zA-Z0-9_]*(?:\.[a-zA-Z0-9_]+)+$/.test(input);
          if (!isDottedPackage) {
            try {
              const hits = await api.searchPlayStore(input, 1);
              if (hits.length > 0 && hits[0].package_name) {
                resultScan = await api.scanPackageName(hits[0].package_name);
              } else {
                resultScan = await api.scanPackageName(input);
              }
            } catch {
              resultScan = await api.scanPackageName(input);
            }
          } else {
            resultScan = await api.scanPackageName(input);
          }
        }
      }

      if (pollTimer) clearInterval(pollTimer);
      if (startedApkDownload) {
        setApkDownloadState({
          visible: true,
          percent: 100,
          status: "completed",
          message: "Forensic analysis complete.",
        });
        setTimeout(() => setApkDownloadState(null), 3000);
      }

      // Persist to local client storage & state
      persistScanResult(resultScan);
      const updatedScansMap = { ...scans, [resultScan.scan_id]: resultScan };
      setScans(() => updatedScansMap);

      const activeEmail = (profile?.email || api.adminEmail() || getCurrentScopedEmail()).trim().toLowerCase();
      const newPkg = (resultScan.package_name || "").trim().toLowerCase();

      setOpenTabIdsState((prev) => {
        const filtered = prev.filter((id) => {
          if (id === resultScan.scan_id) return false;
          const s = updatedScansMap[id];
          if (!s) return true;
          const p = (s.package_name || "").trim().toLowerCase();
          if (newPkg && p && newPkg === p) return false;
          return true;
        });
        const next = [resultScan.scan_id, ...filtered];
        lastDashboardOpenTabIds = next;
        saveOpenTabIdsStorage(next, activeEmail);
        return next;
      });

      currentActiveScanIdRef.current = resultScan.scan_id;
      setActiveScanId(resultScan.scan_id);
      if (typeof window !== "undefined") {
        window.history.replaceState(null, "", `/dashboard?scan_id=${encodeURIComponent(resultScan.scan_id)}`);
      }
      setNewScanInput("");
      setRescanSuccessNotice(`Application audit completed: ${resultScan.app_name || resultScan.package_name}`);
    } catch (err: any) {
      if (pollTimer) clearInterval(pollTimer);
      setRescanErrorNotice(err.message || "Failed to audit application target.");
    } finally {
      setIsScanningBackend(false);
    }
  };

  // Re-scan Handler
  const handleRescan = async () => {
    if (!activeScan) return;

    if (!isRescannablePlayStoreApp(activeScan)) {
      setRescanErrorNotice(
        "Rescan is exclusive to verified Google Play Store applications. Unofficial APK binaries are safely purged after analysis."
      );
      return;
    }

    setIsRescanning(true);
    setRescanProgress(15);
    setRescanSuccessNotice(null);
    setRescanErrorNotice(null);

    const progressTimer = setInterval(() => {
      setRescanProgress((prev) => {
        if (prev >= 90) return prev;
        return prev + 15;
      });
    }, 400);

    try {
      const updated = await api.rescan(activeScan.scan_id, activeScan.model_used, activeScan);
      clearInterval(progressTimer);
      setRescanProgress(100);

      const oldScanId = activeScan.scan_id;
      const newScanId = updated?.scan_id || oldScanId;

      persistScanResult(updated);
      setScans((prev) => {
        const next: Record<string, ScanResult> = { ...prev, [newScanId]: updated };
        if (oldScanId !== newScanId) {
          delete next[oldScanId];
        }
        return next;
      });

      const activeEmail = (profile?.email || api.adminEmail() || getCurrentScopedEmail()).trim().toLowerCase();

      currentActiveScanIdRef.current = newScanId;
      setActiveScanId(newScanId);
      if (typeof window !== "undefined") {
        window.history.replaceState(null, "", `/dashboard?scan_id=${encodeURIComponent(newScanId)}`);
      }

      setOpenTabIdsState((prev) => {
        const replaced = prev.map((id) => (id === oldScanId ? newScanId : id));
        if (!replaced.includes(newScanId)) {
          replaced.unshift(newScanId);
        }
        lastDashboardOpenTabIds = replaced;
        saveOpenTabIdsStorage(replaced, activeEmail);
        return replaced;
      });

      setRescanSuccessNotice(`Dossier refreshed with real-time telemetry for ${updated.app_name || updated.package_name}`);
    } catch (err: any) {
      clearInterval(progressTimer);
      setRescanErrorNotice(err.message || "Could not re-scan target.");
    } finally {
      setIsRescanning(false);
      setTimeout(() => setRescanProgress(0), 1000);
    }
  };

  // Copilot Message Sender
  const handleSendCopilotMessage = async (customPrompt?: string) => {
    const text = (customPrompt || copilotInput).trim();
    if (!text) return;

    const userTime = new Date().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
    const userMsg: ChatMessage = {
      id: `user-${Date.now()}`,
      sender: "user",
      text,
      timestamp: userTime,
    };

    setChatMessages((prev) => [...prev, userMsg]);
    setCopilotInput("");
    setIsCopilotTyping(true);

    const lowerText = text.toLowerCase();
    const isPlayStoreUrl =
      lowerText.includes("play.google.com") ||
      lowerText.includes("market://") ||
      lowerText.includes("play.app.goo.gl");
    const isDirectApkUrl =
      !isPlayStoreUrl &&
      /(https?:\/\/[^\s]+)/i.test(text);

    let trackerId: string | undefined;
    let pollTimer: ReturnType<typeof setInterval> | null = null;
    if (isDirectApkUrl) {
      trackerId = `copilot-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
      setApkDownloadState({
        visible: true,
        percent: 5,
        status: "downloading",
        message: "Connecting to remote APK server...",
      });
      pollTimer = setInterval(async () => {
        if (!trackerId) return;
        try {
          const prog = await api.getApkDownloadProgress(trackerId);
          if (prog && prog.percent !== undefined) {
            setApkDownloadState({
              visible: true,
              percent: prog.percent,
              downloadedMb: prog.downloaded_mb,
              totalMb: prog.total_mb,
              status: (prog.status || "downloading") as any,
              message: prog.message || "Streaming APK binary...",
            });
            if (prog.status === "completed" || prog.status === "error") {
              if (pollTimer) {
                clearInterval(pollTimer);
                pollTimer = null;
              }
            }
          }
        } catch {}
      }, 350);
    }

    try {
      const historyPayload = JSON.stringify(
        chatMessages.slice(-6).map((m) => ({ sender: m.sender, text: m.text }))
      );
      const resp = await api.copilotChat(
        text,
        activeScan?.scan_id,
        undefined,
        undefined,
        historyPayload,
        trackerId
      );

      if (pollTimer) {
        clearInterval(pollTimer);
        pollTimer = null;
      }
      if (isDirectApkUrl) {
        if (resp?.scan_result?.scan_id) {
          setApkDownloadState({
            visible: true,
            percent: 100,
            status: "completed",
            message: "Forensic analysis complete.",
          });
          setTimeout(() => setApkDownloadState(null), 2500);
        } else {
          setApkDownloadState(null);
        }
      }

      // If Copilot scanned a direct APK URL, Play Store link, package ID, or upload, display it immediately on the Workspace
      const copilotScan: ScanResult | undefined = resp?.scan_result;
      if (copilotScan && copilotScan.scan_id) {
        const activeEmail = (profile?.email || api.adminEmail() || getCurrentScopedEmail()).trim().toLowerCase();
        persistScanResult(copilotScan, activeEmail);

        const newPkg = (copilotScan.package_name || "").trim().toLowerCase();
        const updatedMap: Record<string, ScanResult> = {
          ...lastDashboardScans,
          [copilotScan.scan_id]: copilotScan,
        };
        setScans((prev) => ({ ...prev, [copilotScan.scan_id]: copilotScan }));
        setOpenTabIdsState((prevTabs) => {
          const filtered = prevTabs.filter((id) => {
            if (id === copilotScan.scan_id) return false;
            const existing = updatedMap[id];
            if (!existing) return true;
            const p = (existing.package_name || "").trim().toLowerCase();
            if (newPkg && p && newPkg === p) return false;
            return true;
          });
          const nextTabs = [copilotScan.scan_id, ...filtered];
          lastDashboardOpenTabIds = nextTabs;
          saveOpenTabIdsStorage(nextTabs, activeEmail);
          return nextTabs;
        });

        currentActiveScanIdRef.current = copilotScan.scan_id;
        setActiveScanId(copilotScan.scan_id);
        setIsLoadingInitial(false);
        if (typeof window !== "undefined") {
          window.history.replaceState(
            null,
            "",
            `/dashboard?scan_id=${encodeURIComponent(copilotScan.scan_id)}`
          );
        }
        setRescanSuccessNotice(
          `Application audit completed: ${copilotScan.app_name || copilotScan.package_name}`
        );
      }

      const botMsg: ChatMessage = {
        id: `bot-${Date.now()}`,
        sender: "bot",
        text: resp.reply || "Analysis complete.",
        timestamp: new Date().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }),
        suggestions: resp.suggestions,
        steps: resp.steps,
      };
      setChatMessages((prev) => [...prev, botMsg]);
    } catch (err: any) {
      if (pollTimer) {
        clearInterval(pollTimer);
        pollTimer = null;
      }
      if (isDirectApkUrl) {
        setApkDownloadState({
          visible: true,
          percent: 0,
          status: "error",
          message: err.message || "APK download failed.",
        });
        setTimeout(() => setApkDownloadState(null), 4000);
      }
      const errMsg: ChatMessage = {
        id: `err-${Date.now()}`,
        sender: "bot",
        text: `Threat intelligence query encountered an error: ${err.message || "Failed to reach AI copilot"}`,
        timestamp: new Date().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }),
      };
      setChatMessages((prev) => [...prev, errMsg]);
    } finally {
      if (pollTimer) {
        clearInterval(pollTimer);
        pollTimer = null;
      }
      setIsCopilotTyping(false);
    }
  };

  const handleClearChat = () => {
    setChatMessages([
      {
        id: "welcome-reset",
        sender: "bot",
        text: "Conversation cleared. Ask me about Android permissions, DEX bytecode, or fraud detection models.",
        timestamp: "Just now",
        suggestions: [
          "Is this app safe to install?",
          "What permissions look dangerous?",
        ],
      },
    ]);
  };

  return (
    <div className="flex-1 flex flex-col min-w-0 h-screen overflow-hidden">
      {/* Topbar */}
      <header className="h-14 bg-white border-b border-slate-200/80 flex items-center justify-between px-6 shrink-0 z-30">
        <div className="flex items-center gap-2">
          <span className="text-xs font-semibold text-slate-500">Workspace</span>
          <span className="text-slate-300">/</span>
          <span className="text-xs font-bold text-slate-900">App Safety Report</span>
        </div>

        {/* Quick Target Scan Input with Live Play Store Suggestions */}
        <div ref={searchContainerRef} className="relative flex-1 max-w-lg mx-6 hidden md:block">
          <form
            onSubmit={(e) => {
              e.preventDefault();
              setShowSuggestions(false);
              if (selectedSuggestionIndex >= 0 && playStoreSuggestions[selectedSuggestionIndex]) {
                const s = playStoreSuggestions[selectedSuggestionIndex];
                setNewScanInput(s.package_name);
                handleRunScan(s.package_name);
                return;
              }
              if (newScanInput.trim()) {
                handleRunScan(newScanInput.trim());
              }
            }}
            className="relative flex items-center"
          >
            <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 pointer-events-none" />
            <input
              type="text"
              value={newScanInput}
              onChange={(e) => {
                setNewScanInput(e.target.value);
                setSelectedSuggestionIndex(-1);
              }}
              onFocus={() => {
                if (playStoreSuggestions.length > 0) setShowSuggestions(true);
              }}
              onKeyDown={(e) => {
                if (!showSuggestions || playStoreSuggestions.length === 0) return;
                if (e.key === "ArrowDown") {
                  e.preventDefault();
                  setSelectedSuggestionIndex((prev) => (prev < playStoreSuggestions.length - 1 ? prev + 1 : 0));
                } else if (e.key === "ArrowUp") {
                  e.preventDefault();
                  setSelectedSuggestionIndex((prev) => (prev > 0 ? prev - 1 : playStoreSuggestions.length - 1));
                } else if (e.key === "Escape") {
                  setShowSuggestions(false);
                }
              }}
              placeholder="Search Play Store app (e.g. WhatsApp, Hill Climb), package ID, or link..."
              className="w-full h-8 pl-8 pr-20 rounded-lg bg-slate-50 border border-slate-200 text-xs text-slate-800 placeholder-slate-400 focus:outline-none focus:bg-white focus:border-blue-500 transition-colors"
            />
            <div className="absolute right-1 flex items-center gap-1">
              {isSearchingPlayStore && (
                <RotateCw className="w-3 h-3 text-slate-400 animate-spin mr-0.5" />
              )}
              <button
                type="submit"
                disabled={!newScanInput.trim() || isScanningBackend}
                className="px-2 py-0.5 rounded-md bg-blue-600 hover:bg-blue-700 disabled:opacity-40 text-white text-[11px] font-semibold transition-colors cursor-pointer"
              >
                {isScanningBackend ? <RotateCw className="w-3 h-3 animate-spin" /> : "Scan"}
              </button>
            </div>
          </form>

          {/* Google Play Store Live Search Autocomplete Popup */}
          {showSuggestions && (playStoreSuggestions.length > 0 || (searchCompleted && newScanInput.trim().length >= 2 && !isSearchingPlayStore)) && (
            <div className="absolute left-0 right-0 top-full mt-1.5 bg-white border border-slate-200 rounded-xl shadow-xl overflow-hidden z-50 divide-y divide-slate-100 max-h-80 overflow-y-auto">
              <div className="px-3 py-1.5 bg-slate-50/80 flex items-center justify-between text-[10px] text-slate-400 font-medium">
                <span>Google Play Store Results</span>
                <span>{playStoreSuggestions.length > 0 ? "Click or press Enter to scan" : "No exact match"}</span>
              </div>
              {playStoreSuggestions.length === 0 ? (
                <div className="px-3 py-4 text-center text-xs text-slate-500">
                  No matching Play Store apps found for &ldquo;{newScanInput.trim()}&rdquo;. Press Enter to try direct package lookup.
                </div>
              ) : (
                playStoreSuggestions.map((item, idx) => (
                <div
                  key={item.package_name}
                  onMouseEnter={() => setSelectedSuggestionIndex(idx)}
                  onClick={() => {
                    setShowSuggestions(false);
                    setNewScanInput(item.package_name);
                    handleRunScan(item.package_name);
                  }}
                  className={`flex items-center gap-2.5 px-3 py-2 cursor-pointer transition-colors ${selectedSuggestionIndex === idx ? "bg-blue-50/70" : "hover:bg-slate-50"
                    }`}
                >
                  {item.app_icon ? (
                    <img src={item.app_icon} alt="" loading="lazy" decoding="async" referrerPolicy="no-referrer" className="w-7 h-7 rounded-lg object-cover shrink-0 border border-slate-100" />
                  ) : (
                    <div className="w-7 h-7 rounded-lg bg-blue-50 flex items-center justify-center shrink-0">
                      <Shield className="w-4 h-4 text-blue-600" />
                    </div>
                  )}
                  <div className="flex-1 min-w-0">
                    <div className="flex items-center justify-between gap-1">
                      <span className="text-xs font-semibold text-slate-800 truncate">{item.app_name}</span>
                      {item.score !== undefined && item.score > 0 && (
                        <span className="text-[10px] font-bold text-amber-600 bg-amber-50 px-1.5 py-0.5 rounded shrink-0">
                          ★ {item.score.toFixed(1)}
                        </span>
                      )}
                    </div>
                    <div className="flex items-center gap-1.5 text-[10px] text-slate-400 truncate">
                      <span className="truncate">{item.developer || "Verified Developer"}</span>
                      <span>•</span>
                      <span className="font-mono text-slate-400/80 truncate">{item.package_name}</span>
                    </div>
                  </div>
                </div>
              ))
              )}
            </div>
          )}
        </div>

        {/* Download Telemetry Badge */}
        {apkDownloadState?.visible && (
          <div className="h-8 flex items-center gap-2 px-2.5 bg-blue-50/90 border border-blue-200/90 rounded-lg shrink-0 shadow-sm mr-2 transition-all">
            {apkDownloadState.status === "completed" ? (
              <CheckCircle2 className="w-3.5 h-3.5 text-emerald-600 shrink-0" />
            ) : apkDownloadState.status === "error" ? (
              <AlertCircle className="w-3.5 h-3.5 text-rose-600 shrink-0" />
            ) : (
              <Download className="w-3.5 h-3.5 text-blue-600 animate-bounce shrink-0" />
            )}
            <span className="text-[11px] font-mono font-bold text-blue-700 bg-blue-100/90 px-1.5 py-0.5 rounded">
              {apkDownloadState.percent}%
            </span>
            <div className="w-16 sm:w-20 h-1.5 bg-slate-200/90 rounded-full overflow-hidden shrink-0">
              <div
                className="h-full bg-blue-600 rounded-full transition-all duration-300"
                style={{ width: `${Math.max(5, apkDownloadState.percent)}%` }}
              />
            </div>
          </div>
        )}

        {/* Header Controls */}
        <div className="flex items-center gap-2">
          {activeScan && (
            <>
              {isRescannablePlayStoreApp(activeScan) ? (
                <button
                  onClick={handleRescan}
                  disabled={isRescanning}
                  className="h-8 px-2.5 rounded-lg bg-white hover:bg-slate-50 border border-slate-200 text-slate-700 text-xs font-medium flex items-center gap-1.5 transition-colors cursor-pointer disabled:opacity-50"
                  title="Re-run live Google Play security pipeline"
                >
                  <RotateCw className={`w-3.5 h-3.5 ${isRescanning ? "animate-spin text-blue-600" : "text-slate-500"}`} />
                  <span className="hidden sm:inline">{isRescanning ? `${rescanProgress}%` : "Rescan"}</span>
                </button>
              ) : (
                <div
                  className="h-8 px-2.5 rounded-lg bg-slate-50 border border-slate-200 text-slate-500 text-xs font-medium flex items-center gap-1.5 cursor-help select-none"
                  title="Rescan is exclusive to Google Play Store applications. Sideloaded / unofficial APK binaries are automatically purged from the secure sandbox."
                >
                  <ShieldCheck className="w-3.5 h-3.5 text-emerald-500" />
                  <span className="hidden sm:inline">Sandbox Purged</span>
                </div>
              )}

              <button
                onClick={() => setIsReportOpen(true)}
                className="h-8 px-2.5 rounded-lg bg-white hover:bg-slate-50 border border-slate-200 text-slate-700 text-xs font-medium flex items-center gap-1.5 transition-colors cursor-pointer"
                title="Export PDF Report"
              >
                <Download className="w-3.5 h-3.5 text-slate-500" />
                <span className="hidden sm:inline">Export PDF</span>
              </button>
            </>
          )}

          <button
            onClick={() => toggleCopilotSidebar()}
            className={`h-8 px-2.5 rounded-lg text-xs font-medium flex items-center gap-1.5 transition-colors cursor-pointer border ${isCopilotSidebarOpen
                ? "bg-slate-900 text-white border-slate-900"
                : "bg-white border-slate-200 text-slate-700 hover:bg-slate-50"
              }`}
            title="Toggle Threat Copilot"
          >
            <Bot className="w-3.5 h-3.5" />
            <span>Copilot</span>
          </button>

          {/* Profile Dropdown */}
          <div ref={userMenuRef} className="relative ml-1">
            <button
              type="button"
              onClick={() => setUserMenuOpen((v) => !v)}
              className="flex items-center gap-2 p-1 pr-2.5 rounded-lg hover:bg-slate-50 border border-slate-200 transition-colors cursor-pointer"
            >
              <div className="w-6 h-6 rounded-md bg-blue-50 border border-blue-200 text-blue-700 flex items-center justify-center font-bold text-[10px]">
                {initials}
              </div>
              <span className="text-xs font-semibold text-slate-800 hidden sm:inline">
                {adminName}
              </span>
              <ChevronDown size={12} className="text-slate-400" />
            </button>

            {userMenuOpen && (
              <div className="absolute right-0 mt-1.5 w-60 bg-white border border-slate-200 rounded-xl p-1.5 z-50 shadow-dropdown animate-in fade-in zoom-in-95">
                <div className="px-3 py-2.5 border-b border-slate-100 flex items-center gap-2.5">
                  <div className="w-9 h-9 rounded-lg bg-blue-50 border border-blue-200 text-blue-700 flex items-center justify-center font-bold text-xs shrink-0">
                    {initials}
                  </div>
                  <div className="min-w-0 flex-1">
                    <div className="text-xs font-semibold text-slate-900 truncate">
                      {adminName}
                    </div>
                    {adminEmail && (
                      <div className="text-[10px] text-slate-500 font-mono truncate">
                        {adminEmail}
                      </div>
                    )}
                    <span className="inline-block mt-0.5 px-1.5 py-0.5 rounded text-[9px] font-mono font-medium bg-slate-100 text-slate-600 border border-slate-200">
                      {adminRole}
                    </span>
                  </div>
                </div>
                <button
                  type="button"
                  onClick={() => {
                    setUserMenuOpen(false);
                    router.push("/settings");
                  }}
                  className="w-full text-left px-3 py-2 mt-1 rounded-lg text-xs font-medium text-slate-700 hover:bg-slate-50 transition-colors cursor-pointer flex items-center justify-between"
                >
                  <span>Operator Settings</span>
                  <kbd className="text-[10px] text-slate-400 font-mono bg-slate-100 px-1 py-0.5 rounded border border-slate-200">Ctrl+,</kbd>
                </button>
                <button
                  type="button"
                  onClick={() => {
                    lastDashboardUserEmail = null;
                    lastDashboardScans = {};
                    lastDashboardOpenTabIds = [];
                    lastDashboardActiveScanId = null;
                    lastDashboardProfile = null;
                    api.logoutAdmin();
                    setUserMenuOpen(false);
                    router.replace("/login");
                  }}
                  className="w-full text-left px-3 py-1.5 mt-0.5 rounded-lg text-xs font-medium text-rose-600 hover:bg-rose-50 transition-colors cursor-pointer"
                >
                  Sign out
                </button>
              </div>
            )}
          </div>
        </div>
      </header>

      {/* Workspace Canvas & Copilot Dock */}
      <div className="flex flex-1 min-h-0 overflow-hidden">
        <div className="flex-1 flex flex-col min-w-0 h-full overflow-hidden bg-[#f8fafc]">
          {/* Tabs Strip */}
          <WorkspaceTabs
            openTabIds={openTabIds}
            activeScanId={activeScanId}
            scans={scans}
            onSelectTab={handleSelectTab}
            onCloseTab={handleCloseTab}
            onNewScan={() => router.push("/new-scan")}
          />

          {/* Scrollable Main Area */}
          <main className="flex-1 min-w-0 overflow-y-auto p-6 space-y-5 scrollbar-thin">
            {rescanSuccessNotice && (
              <div className="p-3.5 rounded-xl bg-emerald-50 border border-emerald-200 text-emerald-900 text-xs flex items-center justify-between shadow-sm animate-in fade-in">
                <div className="flex items-center gap-2">
                  <CheckCircle2 className="w-4 h-4 text-emerald-600 shrink-0" />
                  <span className="font-medium">{rescanSuccessNotice}</span>
                </div>
                <button
                  type="button"
                  onClick={() => setRescanSuccessNotice(null)}
                  className="text-slate-400 hover:text-slate-700 text-xs px-2 py-0.5 cursor-pointer font-medium"
                >
                  Dismiss
                </button>
              </div>
            )}
            {rescanErrorNotice && (
              <div className="p-3.5 rounded-xl bg-rose-50 border border-rose-200 text-rose-900 text-xs flex items-center justify-between shadow-sm animate-in fade-in">
                <div className="flex items-center gap-2">
                  <AlertCircle className="w-4 h-4 text-rose-600 shrink-0" />
                  <span className="font-medium">{rescanErrorNotice}</span>
                </div>
                <button
                  type="button"
                  onClick={() => setRescanErrorNotice(null)}
                  className="text-slate-400 hover:text-slate-700 text-xs px-2 py-0.5 cursor-pointer font-medium"
                >
                  Dismiss
                </button>
              </div>
            )}

            {isLoadingInitial ? (
              <div className="h-96 flex flex-col items-center justify-center space-y-2 text-slate-500">
                <RotateCw className="w-6 h-6 text-blue-600 animate-spin" />
                <p className="text-xs font-mono">Loading dossier telemetry...</p>
              </div>
            ) : activeScan ? (
              <>
                {/* Hero Application Card */}
                <DossierHeroCard
                  activeScan={activeScan}
                  activeModelMeta={activeModelMeta}
                  onCopyHash={handleCopyHash}
                  copiedHash={copiedHash}
                />

                {/* 3-Column Summary Cards */}
                <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">
                  <SafetyVerdictCard
                    humanVerdict={humanVerdict}
                    viewMode={viewMode}
                    processedModules={processedModules}
                    activeScan={activeScan}
                  />

                  <RocCurveCard
                    activeModelMeta={activeModelMeta}
                    viewMode={viewMode}
                    hasScreenshots={hasScreenshots}
                    overallScore={Number((activeScan?.overall_risk_score ?? 0).toFixed(1))}
                    activeScan={activeScan}
                  />

                  <VisualEvidenceCard
                    activeScan={activeScan}
                    viewMode={viewMode}
                    processedModules={processedModules}
                    onOpenLightbox={(img) => setLightboxImage(img)}
                  />
                </div>

                {/* 8 Forensic Modules Grid */}
                <ForensicGrid
                  processedModules={processedModules}
                  viewMode={viewMode}
                  onSelectModule={(mod) => setSelectedModule(mod)}
                  onToggleViewMode={(mode) => setViewMode(mode)}
                />
              </>
            ) : (
              /* Empty State */
              <div className="h-full flex flex-col items-center justify-center p-8 max-w-xl mx-auto text-center space-y-4">
                <div className="w-12 h-12 rounded-xl bg-blue-50 border border-blue-200 flex items-center justify-center text-blue-600">
                  <Shield className="w-6 h-6" />
                </div>
                <div>
                  <h2 className="text-base font-bold text-slate-900">
                    No Active Security Dossier
                  </h2>
                  <p className="text-xs text-slate-500 mt-1">
                    Enter a Google Play Store URL or upload an APK binary to run a comprehensive forensic audit.
                  </p>
                </div>

                <form
                  onSubmit={(e) => {
                    e.preventDefault();
                    if (newScanInput.trim()) {
                      handleRunScan(newScanInput.trim());
                    }
                  }}
                  className="w-full flex gap-2"
                >
                  <input
                    type="text"
                    value={newScanInput}
                    onChange={(e) => setNewScanInput(e.target.value)}
                    placeholder="e.g. com.spotify.music or Play Store URL..."
                    className="flex-1 h-9 px-3 text-xs bg-white border border-slate-200 rounded-lg focus:outline-none focus:border-blue-500"
                  />
                  <button
                    type="submit"
                    disabled={!newScanInput.trim() || isScanningBackend}
                    className="h-9 px-4 rounded-lg bg-blue-600 hover:bg-blue-700 text-white text-xs font-semibold"
                  >
                    {isScanningBackend ? "Scanning..." : "Audit Target"}
                  </button>
                </form>
              </div>
            )}
          </main>
        </div>

        {/* AI Threat Copilot Dock */}
        <CopilotDock
          isOpen={isCopilotSidebarOpen}
          onClose={() => toggleCopilotSidebar(false)}
          activeScan={activeScan}
          chatMessages={chatMessages}
          copilotInput={copilotInput}
          setCopilotInput={setCopilotInput}
          onSendMessage={handleSendCopilotMessage}
          onClearChat={handleClearChat}
          isTyping={isCopilotTyping}
          downloadProgress={copilotDownloadProgress}
        />
      </div>

      {/* Drill-Down Inspector Modal */}
      <ModuleInspectorModal
        selectedModule={selectedModule}
        onClose={() => setSelectedModule(null)}
      />

      {/* Dossier Report PDF Modal */}
      <DossierReportModal
        isOpen={isReportOpen}
        activeScan={activeScan}
        onClose={() => setIsReportOpen(false)}
      />

      {/* Lightbox Modal */}
      {lightboxImage && (
        <div
          onClick={() => setLightboxImage(null)}
          className="fixed inset-0 z-50 bg-slate-900/60 backdrop-blur-sm flex items-center justify-center p-4 cursor-pointer"
        >
          <div className="bg-white border border-slate-200 rounded-xl p-3 max-w-sm text-center space-y-2 shadow-2xl">
            <img
              src={lightboxImage}
              alt="Enlarged preview"
              referrerPolicy="no-referrer"
              className="max-h-[70vh] rounded-lg object-contain mx-auto shadow-sm"
            />
            <p className="text-[10px] text-slate-400">Click anywhere to close preview</p>
          </div>
        </div>
      )}
    </div>
  );
}

export default function DashboardPage() {
  return (
    <Suspense
      fallback={
        <div className="flex h-screen w-screen items-center justify-center bg-[#f8fafc]">
          <RotateCw className="w-6 h-6 animate-spin text-blue-600" />
        </div>
      }
    >
      <DashboardContent />
    </Suspense>
  );
}
