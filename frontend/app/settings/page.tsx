"use client";

import React, { useState, useEffect } from "react";
import { useRouter } from "next/navigation";
import Topbar from "@/components/Topbar";
import {
  ShieldCheck,
  Sliders,
  Database,
  KeyRound,
  User,
  Lock,
  Eye,
  EyeOff,
  CheckCircle2,
  AlertTriangle,
  RotateCw,
  LogOut,
  Save,
  Check,
  Cpu,
  HardDrive,
  FileText,
  Mail,
  Shield,
  Trash2,
  Link2,
  Play,
  Upload,
  Package,
} from "lucide-react";
import { api, getEmailInitials } from "@/lib/api";
import clsx from "clsx";

type SettingsTab = "account" | "preferences" | "system";

interface ScanPreferences {
  defaultScanTab: "apk_url" | "play_url" | "apk_upload" | "package_name";
  autoGeneratePdf: boolean;
  tableDensity: "standard" | "compact";
  pageSize: number;
}

const DEFAULT_PREFERENCES: ScanPreferences = {
  defaultScanTab: "apk_url",
  autoGeneratePdf: false,
  tableDensity: "standard",
  pageSize: 10,
};

// Persistent module-level cache across route transitions
type DbStatusMode = "checking" | "connected" | "local_embedded" | "offline";
let lastSettingsDbStatus: DbStatusMode = "checking";
let lastSettingsScansCount = 0;
let lastSettingsSystemInfo: { copilotModel?: string; mongoDb?: string; version?: string } = {
  copilotModel: "gemini-2.5-flash",
  mongoDb: "appshield_reports",
  version: "0.1.0",
};
let lastSettingsProfile: {
  email?: string;
  fullName?: string;
  username?: string;
  role?: string;
} | null = null;

function resetSettingsCache() {
  lastSettingsDbStatus = "checking";
  lastSettingsScansCount = 0;
  lastSettingsSystemInfo = {
    copilotModel: "gemini-2.5-flash",
    mongoDb: "appshield_reports",
    version: "0.1.0",
  };
  lastSettingsProfile = null;
}

export default function SettingsPage() {
  const router = useRouter();
  const [activeTab, setActiveTab] = useState<SettingsTab>("account");

  // System & Stats
  const [dbStatus, setDbStatusState] = useState<DbStatusMode>(lastSettingsDbStatus);
  const [scansCount, setScansCountState] = useState<number>(lastSettingsScansCount);
  const [systemInfo, setSystemInfoState] = useState<{ copilotModel?: string; mongoDb?: string; version?: string }>(lastSettingsSystemInfo);
  const [isRefreshingStats, setIsRefreshingStats] = useState(false);
  const [isClearing, setIsClearing] = useState(false);
  const [clearMessage, setClearMessage] = useState<{ text: string; isError: boolean } | null>(null);
  const [confirmClear, setConfirmClear] = useState(false);

  // User Profile
  const [profile, setProfileState] = useState(lastSettingsProfile);

  const setDbStatus = (val: DbStatusMode) => {
    lastSettingsDbStatus = val;
    setDbStatusState(val);
  };

  const setScansCount = (val: number) => {
    lastSettingsScansCount = val;
    setScansCountState(val);
  };

  const setSystemInfo = (val: { copilotModel?: string; mongoDb?: string; version?: string }) => {
    lastSettingsSystemInfo = val;
    setSystemInfoState(val);
  };

  const setProfile = (val: any) => {
    lastSettingsProfile = val;
    setProfileState(val);
  };

  // Change Password Form State
  const [currentPassword, setCurrentPassword] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [showCurrentPass, setShowCurrentPass] = useState(false);
  const [showNewPass, setShowNewPass] = useState(false);
  const [showConfirmPass, setShowConfirmPass] = useState(false);
  const [isUpdatingPassword, setIsUpdatingPassword] = useState(false);
  const [passwordSuccess, setPasswordSuccess] = useState<string | null>(null);
  const [passwordError, setPasswordError] = useState<string | null>(null);

  // Preferences State
  const [preferences, setPreferences] = useState<ScanPreferences>(DEFAULT_PREFERENCES);
  const [preferencesSaved, setPreferencesSaved] = useState(false);

  // Load profile and preferences on mount
  useEffect(() => {
    reloadProfile();
    fetchStats(false);
    loadPreferences();

    const handleUserChanged = () => {
      if (!api.isAdminAuthenticated()) {
        resetSettingsCache();
        setProfileState(null);
        return;
      }
      reloadProfile();
      fetchStats(true);
    };
    window.addEventListener("appshield_user_changed", handleUserChanged);
    return () => window.removeEventListener("appshield_user_changed", handleUserChanged);
  }, []);

  const loadPreferences = () => {
    try {
      const stored = localStorage.getItem("appshield_preferences");
      if (stored) {
        setPreferences({ ...DEFAULT_PREFERENCES, ...JSON.parse(stored) });
      }
    } catch { }
  };

  const handleSavePreferences = () => {
    try {
      localStorage.setItem("appshield_preferences", JSON.stringify(preferences));
      setPreferencesSaved(true);
      setTimeout(() => setPreferencesSaved(false), 3000);
    } catch { }
  };

  const reloadProfile = () => {
    api.getCurrentUser?.()
      .then((data: any) => {
        if (data && (data.email || data.username)) {
          setProfile({
            email: data.email,
            fullName: data.full_name,
            username: data.username,
            role: data.role,
          });
        }
      })
      .catch(() => { });
  };

  const fetchStats = async (force = false) => {
    setIsRefreshingStats(true);
    try {
      const health = await api.health(force);
      if (health) {
        const mode: DbStatusMode = health.mongodb_online
          ? "connected"
          : health.database_mode === "local_embedded"
            ? "local_embedded"
            : "offline";
        setDbStatus(mode);
        setSystemInfo({
          copilotModel: health.copilot_model || "gemini-2.5-flash",
          mongoDb: health.mongo_db || "appshield_reports",
          version: health.version || "0.1.0",
        });
      } else {
        setDbStatus("offline");
      }
      const history = await api.scanHistory(100, false, force);
      if (history && Array.isArray(history.scans)) {
        setScansCount(history.scans.length);
      }
    } catch {
      setDbStatus("offline");
    } finally {
      setIsRefreshingStats(false);
    }
  };

  const handleClearHistory = async () => {
    setIsClearing(true);
    setClearMessage(null);
    try {
      await api.clearScanHistory();
      setClearMessage({
        text: "All stored scan dossiers and caches purged successfully.",
        isError: false,
      });
      setConfirmClear(false);
      setScansCount(0);
      fetchStats(true);
    } catch (err: any) {
      setClearMessage({
        text: `Failed to clear scans: ${err?.message || "Connection error"}`,
        isError: true,
      });
    } finally {
      setIsClearing(false);
    }
  };

  const handleLogout = () => {
    resetSettingsCache();
    api.logoutAdmin();
    router.push("/login");
  };

  // Password validation checks
  const passHasLength = newPassword.length >= 8;
  const passHasUpper = /[A-Z]/.test(newPassword);
  const passHasLower = /[a-z]/.test(newPassword);
  const passHasDigit = /\d/.test(newPassword);
  const passHasSpecial = /[!@#$%^&*()_+\-=\[\]{}|;:,.<>?/~`'\"\\^]/.test(newPassword);
  const passMatches = newPassword.length > 0 && newPassword === confirmPassword;
  const passIsValid = passHasLength && passHasUpper && passHasLower && passHasDigit && passHasSpecial && passMatches;

  const handlePasswordSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setPasswordError(null);
    setPasswordSuccess(null);

    if (!currentPassword.trim()) {
      setPasswordError("Please enter your current password.");
      return;
    }
    if (!passIsValid) {
      setPasswordError("Please meet all password security requirements before submitting.");
      return;
    }

    setIsUpdatingPassword(true);
    try {
      const res = await api.changePassword(currentPassword, newPassword);
      setPasswordSuccess(res?.message || "Password updated successfully. Use this new password for your next login.");
      setCurrentPassword("");
      setNewPassword("");
      setConfirmPassword("");
    } catch (err: any) {
      setPasswordError(err?.message || "Failed to update password. Please check your current password.");
    } finally {
      setIsUpdatingPassword(false);
    }
  };

  const adminUser = profile?.username || api.adminUsername() || "admin";
  const adminName = profile?.fullName || api.adminFullName() || adminUser;
  const adminEmail = profile?.email || api.adminEmail() || `${adminUser}@appshield.ai`;
  const adminRole = profile?.role === "super_admin" || profile?.role === "admin"
    ? "Administrator"
    : (api.adminRole() || "Security Analyst");

  const initials = getEmailInitials(adminEmail, adminName);

  return (
    <div className="flex-1 flex flex-col min-w-0 h-screen overflow-y-auto overflow-x-hidden">
      <Topbar
        title="Settings & Preferences"
        subtitle="Manage authentication security, scanning workflows, and platform telemetry"
      />

      <div className="px-8 py-6 max-w-5xl mx-auto space-y-6">

        {/* Clean Rectangular Tab Navigation */}
        <div className="flex items-center gap-2 border-b border-slate-200 pb-3">
          <button
            type="button"
            onClick={() => setActiveTab("account")}
            className={clsx(
              "px-4 py-2 text-xs font-semibold rounded-lg border transition-all flex items-center gap-2 cursor-pointer",
              activeTab === "account"
                ? "bg-blue-600 text-white border-blue-600 shadow-sm"
                : "bg-white text-slate-600 border-slate-200 hover:bg-slate-50 hover:text-slate-900"
            )}
          >
            <ShieldCheck size={15} />
            <span>Account & Security</span>
          </button>

          <button
            type="button"
            onClick={() => setActiveTab("preferences")}
            className={clsx(
              "px-4 py-2 text-xs font-semibold rounded-lg border transition-all flex items-center gap-2 cursor-pointer",
              activeTab === "preferences"
                ? "bg-blue-600 text-white border-blue-600 shadow-sm"
                : "bg-white text-slate-600 border-slate-200 hover:bg-slate-50 hover:text-slate-900"
            )}
          >
            <Sliders size={15} />
            <span>Scan Preferences</span>
          </button>

          <button
            type="button"
            onClick={() => setActiveTab("system")}
            className={clsx(
              "px-4 py-2 text-xs font-semibold rounded-lg border transition-all flex items-center gap-2 cursor-pointer",
              activeTab === "system"
                ? "bg-blue-600 text-white border-blue-600 shadow-sm"
                : "bg-white text-slate-600 border-slate-200 hover:bg-slate-50 hover:text-slate-900"
            )}
          >
            <Database size={15} />
            <span>System & Storage</span>
          </button>
        </div>

        {/* TAB 1: ACCOUNT & SECURITY */}
        {activeTab === "account" && (
          <div className="space-y-6">
            {/* Profile Card */}
            <div className="bg-white border border-slate-200 rounded-xl p-5 shadow-card space-y-4">
              <div className="flex items-center justify-between pb-3 border-b border-slate-100">
                <div className="flex items-center gap-2.5">
                  <div className="p-1.5 rounded-lg bg-blue-50 text-blue-600">
                    <User size={16} />
                  </div>
                  <div>
                    <h2 className="text-xs font-bold text-slate-900 uppercase font-mono tracking-wider">
                      Operator Identity
                    </h2>
                    <p className="text-[11px] text-slate-500 font-mono">
                      {dbStatus === "local_embedded"
                        ? "Backed by Local Embedded JSON Store"
                        : "Synchronized with MongoDB"}
                    </p>
                  </div>
                </div>
                <span className="text-[10px] font-mono font-semibold px-2.5 py-1 rounded-md bg-emerald-50 text-emerald-700 border border-emerald-200 flex items-center gap-1.5">
                  <CheckCircle2 size={12} /> Active Session
                </span>
              </div>

              <div className="p-4 rounded-xl bg-slate-50 border border-slate-200/90 flex flex-col sm:flex-row items-start sm:items-center justify-between gap-4">
                <div className="flex items-center gap-4">
                  {/* Modern Rectangular Initials Avatar Badge (No Capsule) */}
                  <div className="w-14 h-14 rounded-xl bg-gradient-to-br from-blue-600 to-indigo-700 text-white font-bold font-mono text-xl flex items-center justify-center shadow-sm border border-blue-500/20 shrink-0">
                    {initials}
                  </div>
                  <div>
                    <div className="text-sm font-bold text-slate-900">
                      {adminName}
                    </div>
                    <div className="text-xs font-mono text-slate-600 flex items-center gap-1.5 mt-0.5">
                      <Mail size={12} className="text-slate-400 shrink-0" />
                      <span>{adminEmail}</span>
                    </div>
                    <div className="text-[11px] text-slate-500 mt-1 flex items-center gap-2">
                      <span className="px-2 py-0.5 rounded-md bg-blue-100 text-blue-700 font-mono font-bold text-[10px]">
                        {adminRole}
                      </span>
                      <span>Initials badge generated from email address</span>
                    </div>
                  </div>
                </div>

                <button
                  type="button"
                  onClick={handleLogout}
                  className="px-3.5 py-2 rounded-lg bg-white hover:bg-rose-50 text-rose-600 border border-rose-200 text-xs font-semibold transition-colors flex items-center gap-1.5 cursor-pointer shrink-0 shadow-sm"
                >
                  <LogOut size={13} />
                  <span>Sign Out</span>
                </button>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 text-xs pt-1">
                <div className="p-3 rounded-lg bg-slate-50 border border-slate-200">
                  <span className="text-[10px] text-slate-400 font-mono font-semibold uppercase block">Username</span>
                  <span className="text-slate-900 font-mono font-bold mt-0.5 block">{adminUser}</span>
                </div>
                <div className="p-3 rounded-lg bg-slate-50 border border-slate-200">
                  <span className="text-[10px] text-slate-400 font-mono font-semibold uppercase block">Security Role</span>
                  <span className="text-blue-600 font-mono font-semibold mt-0.5 block">{adminRole}</span>
                </div>
                <div className="p-3 rounded-lg bg-slate-50 border border-slate-200">
                  <span className="text-[10px] text-slate-400 font-mono font-semibold uppercase block">Persistence Engine</span>
                  <span className="text-emerald-700 font-mono font-semibold mt-0.5 block">
                    {dbStatus === "local_embedded" ? "Local JSON / users" : "MongoDB / users"}
                  </span>
                </div>
              </div>
            </div>

            {/* Change Password Card */}
            <div className="bg-white border border-slate-200 rounded-xl p-5 shadow-card space-y-4">
              <div className="flex items-center justify-between pb-3 border-b border-slate-100">
                <div className="flex items-center gap-2.5">
                  <div className="p-1.5 rounded-lg bg-indigo-50 text-indigo-600">
                    <KeyRound size={16} />
                  </div>
                  <div>
                    <h2 className="text-xs font-bold text-slate-900 uppercase font-mono tracking-wider">
                      Update Access Password
                    </h2>
                    <p className="text-[11px] text-slate-500 font-mono">Enforce strong credentials for your operator account</p>
                  </div>
                </div>
              </div>

              {passwordSuccess && (
                <div className="p-3 rounded-lg bg-emerald-50 border border-emerald-200 text-emerald-800 text-xs flex items-center gap-2">
                  <CheckCircle2 size={15} className="text-emerald-600 shrink-0" />
                  <span>{passwordSuccess}</span>
                </div>
              )}

              {passwordError && (
                <div className="p-3 rounded-lg bg-rose-50 border border-rose-200 text-rose-800 text-xs flex items-center gap-2">
                  <AlertTriangle size={15} className="text-rose-600 shrink-0" />
                  <span>{passwordError}</span>
                </div>
              )}

              <form onSubmit={handlePasswordSubmit} className="space-y-4">
                <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                  {/* Current Password */}
                  <div>
                    <label className="block text-xs font-semibold text-slate-700 mb-1">
                      Current Password
                    </label>
                    <div className="relative">
                      <input
                        type={showCurrentPass ? "text" : "password"}
                        value={currentPassword}
                        onChange={(e) => setCurrentPassword(e.target.value)}
                        placeholder="••••••••••••"
                        className="w-full h-9 px-3 pr-8 rounded-lg bg-white border border-slate-200 text-xs text-slate-900 placeholder-slate-400 focus:outline-none focus:border-blue-500 font-mono"
                        required
                      />
                      <button
                        type="button"
                        onClick={() => setShowCurrentPass(!showCurrentPass)}
                        className="absolute right-2.5 top-2.5 text-slate-400 hover:text-slate-600 cursor-pointer"
                      >
                        {showCurrentPass ? <EyeOff size={13} /> : <Eye size={13} />}
                      </button>
                    </div>
                  </div>

                  {/* New Password */}
                  <div>
                    <label className="block text-xs font-semibold text-slate-700 mb-1">
                      New Password
                    </label>
                    <div className="relative">
                      <input
                        type={showNewPass ? "text" : "password"}
                        value={newPassword}
                        onChange={(e) => setNewPassword(e.target.value)}
                        placeholder="••••••••••••"
                        className="w-full h-9 px-3 pr-8 rounded-lg bg-white border border-slate-200 text-xs text-slate-900 placeholder-slate-400 focus:outline-none focus:border-blue-500 font-mono"
                        required
                      />
                      <button
                        type="button"
                        onClick={() => setShowNewPass(!showNewPass)}
                        className="absolute right-2.5 top-2.5 text-slate-400 hover:text-slate-600 cursor-pointer"
                      >
                        {showNewPass ? <EyeOff size={13} /> : <Eye size={13} />}
                      </button>
                    </div>
                  </div>

                  {/* Confirm Password */}
                  <div>
                    <label className="block text-xs font-semibold text-slate-700 mb-1">
                      Confirm New Password
                    </label>
                    <div className="relative">
                      <input
                        type={showConfirmPass ? "text" : "password"}
                        value={confirmPassword}
                        onChange={(e) => setConfirmPassword(e.target.value)}
                        placeholder="••••••••••••"
                        className="w-full h-9 px-3 pr-8 rounded-lg bg-white border border-slate-200 text-xs text-slate-900 placeholder-slate-400 focus:outline-none focus:border-blue-500 font-mono"
                        required
                      />
                      <button
                        type="button"
                        onClick={() => setShowConfirmPass(!showConfirmPass)}
                        className="absolute right-2.5 top-2.5 text-slate-400 hover:text-slate-600 cursor-pointer"
                      >
                        {showConfirmPass ? <EyeOff size={13} /> : <Eye size={13} />}
                      </button>
                    </div>
                  </div>
                </div>

                {/* Password Requirements Checklist */}
                <div className="p-3.5 rounded-lg bg-slate-50 border border-slate-200 space-y-2">
                  <span className="text-[11px] font-semibold text-slate-700 block">
                    Password Security Criteria:
                  </span>
                  <div className="grid grid-cols-2 sm:grid-cols-3 gap-2 text-[11px] font-mono">
                    <div className={clsx("flex items-center gap-1.5", passHasLength ? "text-emerald-700 font-semibold" : "text-slate-400")}>
                      <div className={clsx("w-3.5 h-3.5 rounded-sm flex items-center justify-center border", passHasLength ? "bg-emerald-100 border-emerald-300" : "bg-white border-slate-200")}>
                        {passHasLength && <Check size={10} />}
                      </div>
                      <span>8+ Characters</span>
                    </div>

                    <div className={clsx("flex items-center gap-1.5", passHasUpper ? "text-emerald-700 font-semibold" : "text-slate-400")}>
                      <div className={clsx("w-3.5 h-3.5 rounded-sm flex items-center justify-center border", passHasUpper ? "bg-emerald-100 border-emerald-300" : "bg-white border-slate-200")}>
                        {passHasUpper && <Check size={10} />}
                      </div>
                      <span>1+ Uppercase (A-Z)</span>
                    </div>

                    <div className={clsx("flex items-center gap-1.5", passHasLower ? "text-emerald-700 font-semibold" : "text-slate-400")}>
                      <div className={clsx("w-3.5 h-3.5 rounded-sm flex items-center justify-center border", passHasLower ? "bg-emerald-100 border-emerald-300" : "bg-white border-slate-200")}>
                        {passHasLower && <Check size={10} />}
                      </div>
                      <span>1+ Lowercase (a-z)</span>
                    </div>

                    <div className={clsx("flex items-center gap-1.5", passHasDigit ? "text-emerald-700 font-semibold" : "text-slate-400")}>
                      <div className={clsx("w-3.5 h-3.5 rounded-sm flex items-center justify-center border", passHasDigit ? "bg-emerald-100 border-emerald-300" : "bg-white border-slate-200")}>
                        {passHasDigit && <Check size={10} />}
                      </div>
                      <span>1+ Number (0-9)</span>
                    </div>

                    <div className={clsx("flex items-center gap-1.5", passHasSpecial ? "text-emerald-700 font-semibold" : "text-slate-400")}>
                      <div className={clsx("w-3.5 h-3.5 rounded-sm flex items-center justify-center border", passHasSpecial ? "bg-emerald-100 border-emerald-300" : "bg-white border-slate-200")}>
                        {passHasSpecial && <Check size={10} />}
                      </div>
                      <span>1+ Special (!@#$)</span>
                    </div>

                    <div className={clsx("flex items-center gap-1.5", passMatches ? "text-emerald-700 font-semibold" : "text-slate-400")}>
                      <div className={clsx("w-3.5 h-3.5 rounded-sm flex items-center justify-center border", passMatches ? "bg-emerald-100 border-emerald-300" : "bg-white border-slate-200")}>
                        {passMatches && <Check size={10} />}
                      </div>
                      <span>Passwords Match</span>
                    </div>
                  </div>
                </div>

                <div className="flex justify-end pt-1">
                  <button
                    type="submit"
                    disabled={isUpdatingPassword || !passIsValid || !currentPassword}
                    className="px-4 py-2 rounded-lg bg-blue-600 hover:bg-blue-700 text-white text-xs font-semibold disabled:opacity-40 transition-colors cursor-pointer flex items-center gap-2 shadow-sm"
                  >
                    {isUpdatingPassword ? <RotateCw size={13} className="animate-spin" /> : <Lock size={13} />}
                    <span>{isUpdatingPassword ? "Updating..." : "Update Password"}</span>
                  </button>
                </div>
              </form>
            </div>
          </div>
        )}

        {/* TAB 2: SCAN PREFERENCES */}
        {activeTab === "preferences" && (
          <div className="space-y-6">
            {preferencesSaved && (
              <div className="p-3.5 rounded-lg bg-emerald-50 border border-emerald-200 text-emerald-800 text-xs flex items-center gap-2 shadow-sm">
                <CheckCircle2 size={16} className="text-emerald-600 shrink-0" />
                <span className="font-semibold">Preferences successfully saved to browser local store.</span>
              </div>
            )}

            {/* Default Ingestion Vector */}
            <div className="bg-white border border-slate-200 rounded-xl p-5 shadow-card space-y-4">
              <div className="flex items-center justify-between pb-3 border-b border-slate-100">
                <div className="flex items-center gap-2.5">
                  <div className="p-1.5 rounded-lg bg-blue-50 text-blue-600">
                    <Sliders size={16} />
                  </div>
                  <div>
                    <h2 className="text-xs font-bold text-slate-900 uppercase font-mono tracking-wider">
                      Default Analysis Vector
                    </h2>
                    <p className="text-[11px] text-slate-500 font-mono">Pre-selected input type when initiating scans</p>
                  </div>
                </div>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                {[
                  {
                    key: "apk_url" as const,
                    title: "Direct Download Link",
                    desc: "Remote APK URL for modded, off-store, and unofficial builds",
                    icon: Link2,
                  },
                  {
                    key: "play_url" as const,
                    title: "Google Play Store",
                    desc: "Official store listing URL with review sentiment audit",
                    icon: Play,
                  },
                  {
                    key: "apk_upload" as const,
                    title: "Upload APK Binary",
                    desc: "Local APK file package uploaded directly from workstation",
                    icon: Upload,
                  },
                  {
                    key: "package_name" as const,
                    title: "Package Identifier",
                    desc: "Direct namespace lookup (e.g. com.whatsapp)",
                    icon: Package,
                  },
                ].map((item) => {
                  const isSelected = preferences.defaultScanTab === item.key;
                  const IconComp = item.icon;
                  return (
                    <div
                      key={item.key}
                      onClick={() => setPreferences({ ...preferences, defaultScanTab: item.key })}
                      className={clsx(
                        "p-3.5 rounded-lg border transition-all cursor-pointer flex items-start gap-3 select-none",
                        isSelected
                          ? "bg-blue-50/60 border-blue-400 shadow-sm"
                          : "bg-slate-50/70 border-slate-200 hover:bg-slate-50 hover:border-slate-300"
                      )}
                    >
                      <div className={clsx(
                        "p-2 rounded-lg shrink-0 mt-0.5",
                        isSelected ? "bg-blue-600 text-white" : "bg-white text-slate-500 border border-slate-200"
                      )}>
                        <IconComp size={16} />
                      </div>
                      <div className="flex-1 min-w-0">
                        <div className="flex items-center justify-between">
                          <span className={clsx("text-xs font-bold", isSelected ? "text-blue-900" : "text-slate-800")}>
                            {item.title}
                          </span>
                          {isSelected && (
                            <span className="text-[10px] font-mono font-semibold px-2 py-0.5 rounded-md bg-blue-600 text-white">
                              Active Default
                            </span>
                          )}
                        </div>
                        <p className="text-[11px] text-slate-500 mt-0.5 leading-snug">
                          {item.desc}
                        </p>
                      </div>
                    </div>
                  );
                })}
              </div>
            </div>

            {/* Automated PDF Report Options */}
            <div className="bg-white border border-slate-200 rounded-xl p-5 shadow-card space-y-4">
              <div className="flex items-center justify-between pb-3 border-b border-slate-100">
                <div className="flex items-center gap-2.5">
                  <div className="p-1.5 rounded-lg bg-indigo-50 text-indigo-600">
                    <FileText size={16} />
                  </div>
                  <div>
                    <h2 className="text-xs font-bold text-slate-900 uppercase font-mono tracking-wider">
                      Executive PDF Dossier
                    </h2>
                    <p className="text-[11px] text-slate-500 font-mono">Automated audit report compilation settings</p>
                  </div>
                </div>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                <div
                  onClick={() => setPreferences({ ...preferences, autoGeneratePdf: false })}
                  className={clsx(
                    "p-3.5 rounded-lg border transition-all cursor-pointer flex items-start gap-3 select-none",
                    !preferences.autoGeneratePdf
                      ? "bg-blue-50/60 border-blue-400 shadow-sm"
                      : "bg-slate-50/70 border-slate-200 hover:bg-slate-50"
                  )}
                >
                  <div className={clsx(
                    "p-2 rounded-lg shrink-0 mt-0.5",
                    !preferences.autoGeneratePdf ? "bg-blue-600 text-white" : "bg-white text-slate-500 border border-slate-200"
                  )}>
                    <FileText size={16} />
                  </div>
                  <div className="flex-1">
                    <div className="flex items-center justify-between">
                      <span className={clsx("text-xs font-bold", !preferences.autoGeneratePdf ? "text-blue-900" : "text-slate-800")}>
                        On-Demand Compilation
                      </span>
                      {!preferences.autoGeneratePdf && (
                        <span className="text-[10px] font-mono font-semibold px-2 py-0.5 rounded-md bg-blue-600 text-white">
                          Selected
                        </span>
                      )}
                    </div>
                    <p className="text-[11px] text-slate-500 mt-0.5">
                      Generate official PDF audit reports only when explicitly requested in the scan dossier.
                    </p>
                  </div>
                </div>

                <div
                  onClick={() => setPreferences({ ...preferences, autoGeneratePdf: true })}
                  className={clsx(
                    "p-3.5 rounded-lg border transition-all cursor-pointer flex items-start gap-3 select-none",
                    preferences.autoGeneratePdf
                      ? "bg-blue-50/60 border-blue-400 shadow-sm"
                      : "bg-slate-50/70 border-slate-200 hover:bg-slate-50"
                  )}
                >
                  <div className={clsx(
                    "p-2 rounded-lg shrink-0 mt-0.5",
                    preferences.autoGeneratePdf ? "bg-blue-600 text-white" : "bg-white text-slate-500 border border-slate-200"
                  )}>
                    <Shield size={16} />
                  </div>
                  <div className="flex-1">
                    <div className="flex items-center justify-between">
                      <span className={clsx("text-xs font-bold", preferences.autoGeneratePdf ? "text-blue-900" : "text-slate-800")}>
                        Auto-Generate Dossier
                      </span>
                      {preferences.autoGeneratePdf && (
                        <span className="text-[10px] font-mono font-semibold px-2 py-0.5 rounded-md bg-blue-600 text-white">
                          Selected
                        </span>
                      )}
                    </div>
                    <p className="text-[11px] text-slate-500 mt-0.5">
                      Immediately synthesize an executive-ready PDF report upon finishing bytecode & LLM analysis.
                    </p>
                  </div>
                </div>
              </div>
            </div>

            {/* Display & Density Settings */}
            <div className="bg-white border border-slate-200 rounded-xl p-5 shadow-card space-y-4">
              <div className="flex items-center justify-between pb-3 border-b border-slate-100">
                <div className="flex items-center gap-2.5">
                  <div className="p-1.5 rounded-lg bg-emerald-50 text-emerald-600">
                    <HardDrive size={16} />
                  </div>
                  <div>
                    <h2 className="text-xs font-bold text-slate-900 uppercase font-mono tracking-wider">
                      Dashboard & Telemetry Display
                    </h2>
                    <p className="text-[11px] text-slate-500 font-mono">Display density and history records pagination</p>
                  </div>
                </div>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                {/* Table Density */}
                <div>
                  <label className="block text-xs font-semibold text-slate-700 mb-1.5">
                    Audit Table Density
                  </label>
                  <div className="grid grid-cols-2 gap-2">
                    <button
                      type="button"
                      onClick={() => setPreferences({ ...preferences, tableDensity: "standard" })}
                      className={clsx(
                        "py-2 px-3 rounded-lg text-xs font-semibold border transition-all cursor-pointer",
                        preferences.tableDensity === "standard"
                          ? "bg-blue-600 text-white border-blue-600 shadow-sm"
                          : "bg-white text-slate-600 border-slate-200 hover:bg-slate-50"
                      )}
                    >
                      Standard Spacing
                    </button>
                    <button
                      type="button"
                      onClick={() => setPreferences({ ...preferences, tableDensity: "compact" })}
                      className={clsx(
                        "py-2 px-3 rounded-lg text-xs font-semibold border transition-all cursor-pointer",
                        preferences.tableDensity === "compact"
                          ? "bg-blue-600 text-white border-blue-600 shadow-sm"
                          : "bg-white text-slate-600 border-slate-200 hover:bg-slate-50"
                      )}
                    >
                      Compact Telemetry
                    </button>
                  </div>
                </div>

                {/* Rows Per Page */}
                <div>
                  <label className="block text-xs font-semibold text-slate-700 mb-1.5">
                    Default History Page Size
                  </label>
                  <div className="grid grid-cols-3 gap-2">
                    {[10, 25, 50].map((num) => (
                      <button
                        key={num}
                        type="button"
                        onClick={() => setPreferences({ ...preferences, pageSize: num })}
                        className={clsx(
                          "py-2 px-3 rounded-lg text-xs font-semibold font-mono border transition-all cursor-pointer",
                          preferences.pageSize === num
                            ? "bg-blue-600 text-white border-blue-600 shadow-sm"
                            : "bg-white text-slate-600 border-slate-200 hover:bg-slate-50"
                        )}
                      >
                        {num} Rows
                      </button>
                    ))}
                  </div>
                </div>
              </div>

              <div className="flex justify-end pt-2 border-t border-slate-100">
                <button
                  type="button"
                  onClick={handleSavePreferences}
                  className="px-4 py-2 rounded-lg bg-blue-600 hover:bg-blue-700 text-white text-xs font-semibold transition-colors cursor-pointer flex items-center gap-1.5 shadow-sm"
                >
                  <Save size={13} />
                  <span>Save Preferences</span>
                </button>
              </div>
            </div>
          </div>
        )}

        {/* TAB 3: SYSTEM & STORAGE */}
        {activeTab === "system" && (
          <div className="space-y-6">
            {clearMessage && (
              <div
                className={clsx(
                  "p-3.5 rounded-lg border text-xs flex items-center justify-between shadow-sm",
                  clearMessage.isError
                    ? "bg-rose-50 border-rose-200 text-rose-900"
                    : "bg-blue-50 border-blue-200 text-blue-900"
                )}
              >
                <div className="flex items-center gap-2">
                  {clearMessage.isError ? (
                    <AlertTriangle className="w-4 h-4 text-rose-600 shrink-0" />
                  ) : (
                    <CheckCircle2 className="w-4 h-4 text-blue-600 shrink-0" />
                  )}
                  <span className="font-medium">{clearMessage.text}</span>
                </div>
                <button
                  type="button"
                  onClick={() => setClearMessage(null)}
                  className="text-slate-400 hover:text-slate-700 text-xs px-2 py-0.5 cursor-pointer"
                >
                  Dismiss
                </button>
              </div>
            )}

            {/* Telemetry Panels Grid */}
            <div className="grid grid-cols-1 md:grid-cols-2 gap-5">
              {/* Panel 1: Database & Storage */}
              <div className="bg-white border border-slate-200 rounded-xl p-5 shadow-card space-y-4">
                <div className="flex items-center justify-between pb-3 border-b border-slate-100">
                  <div className="flex items-center gap-2.5">
                    <div className="p-1.5 rounded-lg bg-emerald-50 text-emerald-600">
                      <Database size={16} />
                    </div>
                    <div>
                      <h2 className="text-xs font-bold text-slate-900 uppercase font-mono tracking-wider">
                        {dbStatus === "local_embedded" ? "Local Embedded Storage" : "MongoDB Storage"}
                      </h2>
                      <p className="text-[11px] text-slate-500 font-mono">Database: {systemInfo.mongoDb}</p>
                    </div>
                  </div>
                  <span className={clsx(
                    "text-[10px] font-mono font-semibold px-2.5 py-1 rounded-md border flex items-center gap-1",
                    dbStatus === "connected"
                      ? "bg-emerald-50 text-emerald-700 border-emerald-200"
                      : dbStatus === "local_embedded"
                        ? "bg-amber-50 text-amber-700 border-amber-200"
                        : dbStatus === "checking"
                          ? "bg-slate-50 text-slate-600 border-slate-200"
                          : "bg-rose-50 text-rose-700 border-rose-200"
                  )}>
                    <span
                      className={clsx(
                        "w-1.5 h-1.5 rounded-sm",
                        dbStatus === "connected"
                          ? "bg-emerald-500"
                          : dbStatus === "local_embedded"
                            ? "bg-amber-500"
                            : dbStatus === "checking"
                              ? "bg-slate-400"
                              : "bg-rose-500"
                      )}
                    />
                    {dbStatus === "connected"
                      ? "Connected"
                      : dbStatus === "local_embedded"
                        ? "Local Embedded"
                        : dbStatus === "checking"
                          ? "Checking..."
                          : "Offline"}
                  </span>
                </div>

                <div className="grid grid-cols-2 gap-3 text-xs">
                  <div className="p-3 rounded-lg bg-slate-50 border border-slate-200">
                    <span className="text-[10px] text-slate-400 font-mono font-semibold uppercase block">Database Name</span>
                    <span className="text-slate-900 font-mono text-[11px] font-semibold mt-0.5 block">{systemInfo.mongoDb}</span>
                  </div>
                  <div className="p-3 rounded-lg bg-slate-50 border border-slate-200">
                    <span className="text-[10px] text-slate-400 font-mono font-semibold uppercase block">Persisted Dossiers</span>
                    <span className="text-blue-600 font-mono text-[11px] font-bold mt-0.5 block">{scansCount} records</span>
                  </div>
                </div>

                {/* Purge Database Action */}
                <div className="pt-3 border-t border-slate-100">
                  <div className="flex items-center justify-between gap-3">
                    <div>
                      <span className="text-xs font-semibold text-slate-800 block">Purge Database Records</span>
                      <span className="text-[11px] text-slate-400 block">Clear all stored scans to restart from zero</span>
                    </div>

                    {!confirmClear ? (
                      <button
                        type="button"
                        onClick={() => setConfirmClear(true)}
                        className="px-3.5 py-1.5 rounded-lg text-rose-600 hover:text-rose-700 hover:bg-rose-50 border border-rose-200 text-xs font-semibold transition-colors cursor-pointer shrink-0"
                      >
                        Purge Scans
                      </button>
                    ) : (
                      <div className="flex items-center gap-1.5">
                        <button
                          type="button"
                          onClick={handleClearHistory}
                          disabled={isClearing}
                          className="px-3 py-1.5 rounded-lg bg-rose-600 hover:bg-rose-700 text-white text-xs font-semibold flex items-center gap-1 transition-colors cursor-pointer disabled:opacity-50"
                        >
                          {isClearing ? <RotateCw size={12} className="animate-spin" /> : <Trash2 size={12} />}
                          <span>Confirm Purge</span>
                        </button>
                        <button
                          type="button"
                          onClick={() => setConfirmClear(false)}
                          className="px-3 py-1.5 rounded-lg bg-slate-100 hover:bg-slate-200 text-slate-600 text-xs font-semibold cursor-pointer"
                        >
                          Cancel
                        </button>
                      </div>
                    )}
                  </div>
                </div>
              </div>

              {/* Panel 2: Threat Copilot & Analysis Engine */}
              <div className="bg-white border border-slate-200 rounded-xl p-5 shadow-card space-y-4">
                <div className="flex items-center justify-between pb-3 border-b border-slate-100">
                  <div className="flex items-center gap-2.5">
                    <div className="p-1.5 rounded-lg bg-blue-50 text-blue-600">
                      <Cpu size={16} />
                    </div>
                    <div>
                      <h2 className="text-xs font-bold text-slate-900 uppercase font-mono tracking-wider">
                        Threat Analysis Engine
                      </h2>
                      <p className="text-[11px] text-slate-500 font-mono">Multimodal Copilot & Decompiler Stack</p>
                    </div>
                  </div>
                  <span className="text-[10px] font-mono font-semibold px-2.5 py-1 rounded-md bg-blue-50 text-blue-700 border border-blue-200">
                    Operational
                  </span>
                </div>

                <div className="space-y-2 text-xs">
                  <div className="p-3 rounded-lg bg-slate-50 border border-slate-200 flex items-center justify-between">
                    <div>
                      <span className="text-[10px] text-slate-400 font-mono font-semibold uppercase block">Primary LLM</span>
                      <span className="text-slate-900 font-mono font-bold">{systemInfo.copilotModel}</span>
                    </div>
                    <span className="text-[10px] font-mono text-emerald-700 bg-emerald-50 px-2 py-0.5 rounded-md border border-emerald-200">
                      High Speed & Reasoning
                    </span>
                  </div>

                  <div className="p-3 rounded-lg bg-slate-50 border border-slate-200 flex items-center justify-between">
                    <div>
                      <span className="text-[10px] text-slate-400 font-mono font-semibold uppercase block">Offline Fallback</span>
                      <span className="text-slate-900 font-mono text-[11px]">Rule-Based Local SOC Analyst</span>
                    </div>
                    <span className="text-[10px] font-mono text-slate-600 bg-white px-2 py-0.5 rounded-md border border-slate-200">
                      Active
                    </span>
                  </div>

                  <div className="p-3 rounded-lg bg-slate-50 border border-slate-200 flex items-center justify-between">
                    <div>
                      <span className="text-[10px] text-slate-400 font-mono font-semibold uppercase block">Bytecode Decompiler</span>
                      <span className="text-slate-900 font-mono text-[11px]">Androguard & AXML Parser</span>
                    </div>
                    <span className="text-[10px] font-mono text-emerald-700 bg-emerald-50 px-2 py-0.5 rounded-md border border-emerald-200">
                      Ready
                    </span>
                  </div>
                </div>
              </div>
            </div>

            {/* Refresh Health Card */}
            <div className="p-4 rounded-xl bg-white border border-slate-200 flex items-center justify-between shadow-card">
              <div>
                <span className="text-xs font-bold text-slate-900 block">Platform Telemetry Sync</span>
                <span className="text-[11px] text-slate-500 block">Re-ping FastAPI backend and fetch latest MongoDB record counts</span>
              </div>
              <button
                type="button"
                onClick={() => fetchStats(true)}
                disabled={isRefreshingStats}
                className="px-3.5 py-2 rounded-lg bg-white hover:bg-slate-50 text-slate-700 border border-slate-200 text-xs font-semibold transition-colors flex items-center gap-1.5 cursor-pointer shadow-sm disabled:opacity-50"
              >
                <RotateCw size={13} className={clsx(isRefreshingStats && "animate-spin")} />
                <span>{isRefreshingStats ? "Pinging..." : "Refresh Status"}</span>
              </button>
            </div>
          </div>
        )}

      </div>
    </div>
  );
}
