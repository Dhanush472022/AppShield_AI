"use client";

import React, { useState, useEffect } from "react";
import Sidebar from "@/components/Sidebar";
import Topbar from "@/components/Topbar";
import {
  Settings,
  Database,
  BrainCircuit,
  Trash2,
  CheckCircle2,
  AlertTriangle,
  RotateCw,
  User,
  Sliders,
  ShieldAlert,
  Server,
  KeyRound,
  ExternalLink,
  Mail,
  UploadCloud,
  Camera,
} from "lucide-react";
import { api } from "@/lib/api";
import clsx from "clsx";

function GoogleIcon() {
  return (
    <svg className="w-3.5 h-3.5" viewBox="0 0 24 24" fill="none">
      <path
        d="M22.56 12.25c0-.78-.07-1.53-.2-2.25H12v4.26h5.92c-.26 1.37-1.04 2.53-2.21 3.31v2.77h3.57c2.08-1.92 3.28-4.74 3.28-8.09z"
        fill="#4285F4"
      />
      <path
        d="M12 23c2.97 0 5.46-.98 7.28-2.66l-3.57-2.77c-.98.66-2.23 1.06-3.71 1.06-2.86 0-5.29-1.93-6.16-4.53H2.18v2.84C3.99 20.53 7.7 23 12 23z"
        fill="#34A853"
      />
      <path
        d="M5.84 14.09c-.22-.66-.35-1.36-.35-2.09s.13-1.43.35-2.09V7.06H2.18C1.43 8.55 1 10.22 1 12s.43 3.45 1.18 4.94l2.85-2.22.81-.63z"
        fill="#FBBC05"
      />
      <path
        d="M12 5.38c1.62 0 3.06.56 4.21 1.64l3.15-3.15C17.45 2.09 14.97 1 12 1 7.7 1 3.99 3.47 2.18 7.06l3.66 2.84c.87-2.6 3.3-4.52 6.16-4.52z"
        fill="#EA4335"
      />
    </svg>
  );
}

export default function SettingsPage() {
  const [dbStatus, setDbStatus] = useState<"checking" | "online" | "offline">("checking");
  const [scansCount, setScansCount] = useState<number>(0);
  const [isClearing, setIsClearing] = useState(false);
  const [clearMessage, setClearMessage] = useState<string | null>(null);
  const [confirmClear, setConfirmClear] = useState(false);

  const [profile, setProfile] = useState<{
    email?: string;
    fullName?: string;
    username?: string;
    avatarUrl?: string;
    role?: string;
  } | null>(null);
  const [avatarError, setAvatarError] = useState(false);
  const [isUploading, setIsUploading] = useState(false);
  const [isSwitchingUser, setIsSwitchingUser] = useState(false);
  const [switchEmail, setSwitchEmail] = useState("");
  const [photoMessage, setPhotoMessage] = useState<string | null>(null);
  const [showUrlInput, setShowUrlInput] = useState(false);
  const [customPhotoUrl, setCustomPhotoUrl] = useState("");
  const fileInputRef = React.useRef<HTMLInputElement>(null);

  const reloadProfile = () => {
    api.getCurrentUser?.()
      .then((data: any) => {
        if (data && (data.email || data.avatar_url || data.username)) {
          setProfile({
            email: data.email,
            fullName: data.full_name,
            username: data.username,
            avatarUrl: data.avatar_url,
            role: data.role,
          });
          setAvatarError(false);
        }
      })
      .catch(() => {});
  };

  useEffect(() => {
    fetchStats();
    reloadProfile();

    const handleUserChanged = () => {
      reloadProfile();
    };
    window.addEventListener("appshield_user_changed", handleUserChanged);
    return () => window.removeEventListener("appshield_user_changed", handleUserChanged);
  }, []);

  const adminUser = profile?.username || api.adminUsername() || "admin";
  const adminName = profile?.fullName || api.adminFullName() || adminUser;
  const adminEmail = profile?.email || api.adminEmail() || `${adminUser}@appshield.ai`;
  const adminAvatar = profile?.avatarUrl || api.adminAvatar();
  const adminRole = profile?.role === "super_admin" || profile?.role === "admin"
    ? "Administrator"
    : (api.adminRole() || "Administrator");

  useEffect(() => {
    setAvatarError(false);
  }, [adminAvatar]);

  const initials = (() => {
    const raw = adminName || adminEmail || "OP";
    const clean = raw.split("@")[0];
    const parts = clean.split(/[@._ -]/).filter(Boolean);
    if (parts.length >= 2) return (parts[0][0] + parts[1][0]).toUpperCase();
    return clean.slice(0, 2).toUpperCase();
  })();

  const handleSwitchUser = async (targetEmail: string) => {
    const clean = targetEmail.trim().toLowerCase();
    if (!clean || !clean.includes("@")) {
      setPhotoMessage("Please enter a valid Gmail address (e.g. dhanushbs47@gmail.com).");
      return;
    }
    setIsSwitchingUser(true);
    setPhotoMessage(null);
    try {
      const isDhanush = clean.includes("dhanush");
      const name = isDhanush ? "Dhanush" : clean.split("@")[0].toUpperCase();
      const res = await api.switchUser(clean, name);
      reloadProfile();
      setAvatarError(false);
      setPhotoMessage(`Switched active operator to ${clean}. Profile photo and email synced with MongoDB!`);
      setSwitchEmail("");
    } catch (err: any) {
      setPhotoMessage(`Failed to switch user: ${err.message || "Error"}`);
    } finally {
      setIsSwitchingUser(false);
    }
  };

  const handlePhotoUpload = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    setIsUploading(true);
    setPhotoMessage(null);
    try {
      const res = await api.uploadAvatar(file);
      if (res && res.avatar_url) {
        setProfile((prev) => ({
          ...prev,
          avatarUrl: res.avatar_url,
        }));
        setAvatarError(false);
        setPhotoMessage("Profile photo uploaded and stored in MongoDB successfully!");
      }
    } catch (err: any) {
      setPhotoMessage(`Upload failed: ${err.message || "Error"}`);
    } finally {
      setIsUploading(false);
    }
  };

  const handleSavePhotoUrl = async () => {
    const trimmed = customPhotoUrl.trim();
    if (!trimmed) return;
    setIsUploading(true);
    setPhotoMessage(null);
    try {
      const res = await api.updateProfile({ avatar_url: trimmed });
      if (res && res.avatar_url) {
        setProfile((prev) => ({
          ...prev,
          avatarUrl: res.avatar_url,
        }));
        setAvatarError(false);
        setShowUrlInput(false);
        setPhotoMessage("Profile picture URL saved and updated in MongoDB!");
      }
    } catch (err: any) {
      setPhotoMessage(`Save failed: ${err.message || "Error"}`);
    } finally {
      setIsUploading(false);
    }
  };

  const fetchStats = async () => {
    try {
      const health = await api.health();
      if (health && health.status === "ok") {
        setDbStatus("online");
      }
      const history = await api.scanHistory(100);
      if (history && Array.isArray(history.scans)) {
        setScansCount(history.scans.length);
      }
    } catch {
      setDbStatus("offline");
    }
  };

  useEffect(() => {
    fetchStats();
  }, []);

  const handleClearHistory = async () => {
    setIsClearing(true);
    setClearMessage(null);
    try {
      const res = await fetch("http://localhost:8000/api/scan/history", {
        method: "DELETE",
      });
      const data = await res.json();
      setClearMessage(data.message || "All scan records and caches purged successfully.");
      setConfirmClear(false);
      setScansCount(0);
      fetchStats();
    } catch (err: any) {
      setClearMessage(`Failed to clear scans: ${err?.message || "Error"}`);
    } finally {
      setIsClearing(false);
    }
  };

  return (
    <div className="flex bg-[#f8fafc] min-h-screen text-slate-800 font-sans">
      <Sidebar />
      <main className="flex-1 min-h-screen pb-16 overflow-x-hidden">
        <Topbar title="System & AI Settings" subtitle="Platform telemetry, database persistence & AI Copilot configurations" />

        <div className="px-8 py-6 max-w-5xl mx-auto space-y-6">

          {/* Success Callout */}
          {clearMessage && (
            <div className="p-3.5 rounded-lg bg-blue-50 border border-blue-200 text-blue-900 text-xs flex items-center justify-between shadow-2xs">
              <div className="flex items-center gap-2">
                <CheckCircle2 className="w-4 h-4 text-blue-600 shrink-0" />
                <span className="font-medium">{clearMessage}</span>
              </div>
              <button
                type="button"
                onClick={() => setClearMessage(null)}
                className="text-slate-400 hover:text-slate-700 text-xs px-2 py-0.5"
              >
                Dismiss
              </button>
            </div>
          )}

          {/* 2x2 Grid of Management Panels */}
          <div className="grid grid-cols-1 md:grid-cols-2 gap-5">
            {/* Panel 1: Database & Storage */}
            <div className="bg-white border border-slate-200/90 rounded-xl p-5 shadow-card space-y-4">
              <div className="flex items-center justify-between pb-3 border-b border-slate-100">
                <div className="flex items-center gap-2.5">
                  <div className="p-1 rounded-md bg-emerald-50 text-emerald-600">
                    <Database size={16} />
                  </div>
                  <div>
                    <h2 className="text-xs font-bold text-slate-900 uppercase font-mono tracking-wider">
                      MongoDB Database
                    </h2>
                    <p className="text-[11px] text-slate-500 font-mono">Collection: appshield_reports</p>
                  </div>
                </div>
                <span className="text-[10px] font-mono font-semibold px-2 py-0.5 rounded bg-emerald-50 text-emerald-700 border border-emerald-200">
                  Connected
                </span>
              </div>

              <div className="grid grid-cols-2 gap-3 text-xs">
                <div className="p-3 rounded-lg bg-slate-50 border border-slate-200">
                  <span className="text-[10px] text-slate-400 font-mono font-semibold uppercase block">Host URI</span>
                  <span className="text-slate-900 font-mono text-[11px] font-semibold mt-0.5 block">localhost:27017</span>
                </div>
                <div className="p-3 rounded-lg bg-slate-50 border border-slate-200">
                  <span className="text-[10px] text-slate-400 font-mono font-semibold uppercase block">Stored Scans</span>
                  <span className="text-blue-600 font-mono text-[11px] font-bold mt-0.5 block">{scansCount} records</span>
                </div>
              </div>

              {/* Reset Database Action */}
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
                      className="px-3 py-1.5 rounded-lg text-rose-600 hover:text-rose-700 hover:bg-rose-50 border border-rose-200 text-xs font-semibold transition-colors cursor-pointer shrink-0"
                    >
                      Reset Scans
                    </button>
                  ) : (
                    <div className="flex items-center gap-1.5">
                      <button
                        type="button"
                        onClick={handleClearHistory}
                        disabled={isClearing}
                        className="px-2.5 py-1.5 rounded-lg bg-rose-600 hover:bg-rose-700 text-white text-xs font-semibold flex items-center gap-1 transition-colors cursor-pointer disabled:opacity-50"
                      >
                        {isClearing ? <RotateCw size={12} className="animate-spin" /> : null}
                        <span>Confirm</span>
                      </button>
                      <button
                        type="button"
                        onClick={() => setConfirmClear(false)}
                        className="px-2.5 py-1.5 rounded-lg bg-slate-100 hover:bg-slate-200 text-slate-600 text-xs font-semibold cursor-pointer"
                      >
                        Cancel
                      </button>
                    </div>
                  )}
                </div>
              </div>
            </div>

            {/* Panel 2: Threat Copilot & Inference */}
            <div className="bg-white border border-slate-200/90 rounded-xl p-5 shadow-card space-y-4">
              <div className="flex items-center justify-between pb-3 border-b border-slate-100">
                <div className="flex items-center gap-2.5">
                  <div className="p-1 rounded-md bg-blue-50 text-blue-600">
                    <BrainCircuit size={16} />
                  </div>
                  <div>
                    <h2 className="text-xs font-bold text-slate-900 uppercase font-mono tracking-wider">
                      Google Gemini Copilot
                    </h2>
                    <p className="text-[11px] text-slate-500 font-mono">Multimodal Threat Analyst</p>
                  </div>
                </div>
                <span className="text-[10px] font-mono font-semibold px-2 py-0.5 rounded bg-blue-50 text-blue-700 border border-blue-200">
                  Ready
                </span>
              </div>

              <div className="space-y-2 text-xs">
                <div className="p-3 rounded-lg bg-slate-50 border border-slate-200 flex items-center justify-between">
                  <div>
                    <span className="text-[10px] text-slate-400 font-mono font-semibold uppercase block">Primary LLM</span>
                    <span className="text-slate-900 font-mono font-bold">gemini-3.8-flash</span>
                  </div>
                  <span className="text-[10px] font-mono text-emerald-700 bg-emerald-50 px-2 py-0.5 rounded border border-emerald-200">
                    High Speed & Reasoning
                  </span>
                </div>

                <div className="p-3 rounded-lg bg-slate-50 border border-slate-200 flex items-center justify-between">
                  <div>
                    <span className="text-[10px] text-slate-400 font-mono font-semibold uppercase block">Offline Fallback</span>
                    <span className="text-slate-900 font-mono text-[11px]">Rule-Based Local SOC Analyst</span>
                  </div>
                  <span className="text-[10px] font-mono text-slate-500 bg-white px-2 py-0.5 rounded border border-slate-200">
                    Active
                  </span>
                </div>
              </div>
            </div>

            {/* Panel 3: Risk Threshold Calibration */}
            <div className="bg-white border border-slate-200/90 rounded-xl p-5 shadow-card space-y-4">
              <div className="flex items-center justify-between pb-3 border-b border-slate-100">
                <div className="flex items-center gap-2.5">
                  <div className="p-1 rounded-md bg-indigo-50 text-indigo-600">
                    <Sliders size={16} />
                  </div>
                  <div>
                    <h2 className="text-xs font-bold text-slate-900 uppercase font-mono tracking-wider">
                      Risk Classification Engine
                    </h2>
                    <p className="text-[11px] text-slate-500 font-mono">Ensemble Calibrator</p>
                  </div>
                </div>
                <span className="text-[10px] font-mono text-slate-500">v2.4</span>
              </div>

              <div className="space-y-2 text-xs">
                <div className="flex items-center justify-between p-2.5 rounded-lg bg-emerald-50/60 border border-emerald-200 text-emerald-800">
                  <span className="font-semibold">Safe Tier (Verified Low Risk)</span>
                  <span className="font-mono text-[11px] font-bold">0 — 29</span>
                </div>
                <div className="flex items-center justify-between p-2.5 rounded-lg bg-amber-50/60 border border-amber-200 text-amber-800">
                  <span className="font-semibold">Suspicious Tier (Elevated Audit)</span>
                  <span className="font-mono text-[11px] font-bold">30 — 69</span>
                </div>
                <div className="flex items-center justify-between p-2.5 rounded-lg bg-rose-50/60 border border-rose-200 text-rose-800">
                  <span className="font-semibold">Fraudulent Tier (Immediate Threat)</span>
                  <span className="font-mono text-[11px] font-bold">70 — 100</span>
                </div>
              </div>
            </div>

            {/* Panel 4: Session & Security Identity */}
            <div className="bg-white border border-slate-200/90 rounded-xl p-5 shadow-card space-y-4">
              <div className="flex items-center justify-between pb-3 border-b border-slate-100">
                <div className="flex items-center gap-2.5">
                  <div className="p-1 rounded-md bg-violet-50 text-violet-600">
                    <User size={16} />
                  </div>
                  <div>
                    <h2 className="text-xs font-bold text-slate-900 uppercase font-mono tracking-wider">
                      Operator Identity & Profile
                    </h2>
                    <p className="text-[11px] text-slate-500 font-mono">Synchronized with MongoDB Compass</p>
                  </div>
                </div>
                <span className="text-[10px] font-mono font-semibold px-2 py-0.5 rounded bg-emerald-50 text-emerald-700 border border-emerald-200 flex items-center gap-1">
                  <CheckCircle2 size={11} /> MongoDB Synced
                </span>
              </div>

              {/* Profile Avatar & Info Card */}
              <div className="p-4 rounded-xl bg-slate-50 border border-slate-200/80 space-y-3.5">
                <div className="flex items-center gap-4">
                  <div className="relative shrink-0">
                    {adminAvatar && !avatarError ? (
                      <img
                        src={adminAvatar}
                        alt={adminName}
                        referrerPolicy="no-referrer"
                        className="w-14 h-14 rounded-full object-cover border-2 border-white shadow-sm ring-1 ring-slate-200"
                        onError={(e) => {
                          if (adminEmail?.toLowerCase().includes("dhanush") && !e.currentTarget.src.includes("/avatars/dhanushbs47.png")) {
                            e.currentTarget.src = "/avatars/dhanushbs47.png";
                            return;
                          }
                          setAvatarError(true);
                        }}
                      />
                    ) : (
                      <div className="w-14 h-14 rounded-full bg-slate-100 border border-slate-200 text-slate-400 flex items-center justify-center shadow-2xs">
                        <Camera size={22} className="text-slate-400" />
                      </div>
                    )}
                    <span className="absolute bottom-0 right-0 w-3.5 h-3.5 bg-emerald-500 border-2 border-white rounded-full" title="Active Session" />
                  </div>
                  <div className="min-w-0 flex-1">
                    <div className="text-sm font-bold text-slate-900 truncate">
                      {adminName}
                    </div>
                    <div className="text-xs font-mono text-slate-600 truncate flex items-center gap-1.5 mt-0.5" title={adminEmail}>
                      <Mail size={12} className="text-slate-400 shrink-0" />
                      <span>{adminEmail}</span>
                    </div>
                    <div className="text-[11px] text-slate-400 font-sans mt-0.5">
                      {adminAvatar && !avatarError
                        ? "Real Gmail / Profile photo active & stored in MongoDB"
                        : "No photo set — sync with your Google account or upload below"}
                    </div>
                  </div>
                </div>

                {/* Profile Photo Action Buttons */}
                <div className="pt-2 border-t border-slate-200/60 flex flex-wrap items-center gap-2">
                  <a
                    href={`http://localhost:8000/api/auth/google?origin=${typeof window !== "undefined" ? window.location.origin : "http://localhost:3000"}`}
                    className="h-7 px-2.5 rounded-lg bg-white hover:bg-slate-100 border border-slate-200 text-slate-700 text-xs font-medium flex items-center gap-1.5 transition-colors shadow-2xs cursor-pointer"
                    title="Sign in with Google to sync your real Gmail profile photo"
                  >
                    <GoogleIcon />
                    <span>Sync Gmail Photo</span>
                  </a>

                  <button
                    type="button"
                    onClick={() => fileInputRef.current?.click()}
                    disabled={isUploading}
                    className="h-7 px-2.5 rounded-lg bg-white hover:bg-slate-100 border border-slate-200 text-slate-700 text-xs font-medium flex items-center gap-1.5 transition-colors shadow-2xs cursor-pointer disabled:opacity-50"
                  >
                    <UploadCloud size={13} className="text-slate-500" />
                    <span>{isUploading ? "Uploading..." : "Upload Photo"}</span>
                  </button>
                  <input
                    ref={fileInputRef}
                    type="file"
                    accept="image/*"
                    onChange={handlePhotoUpload}
                    className="hidden"
                  />

                  <button
                    type="button"
                    onClick={() => setShowUrlInput((v) => !v)}
                    className="h-7 px-2.5 rounded-lg bg-white hover:bg-slate-100 border border-slate-200 text-slate-700 text-xs font-medium flex items-center gap-1.5 transition-colors shadow-2xs cursor-pointer"
                  >
                    <ExternalLink size={13} className="text-slate-500" />
                    <span>Photo URL</span>
                  </button>
                </div>

                {showUrlInput && (
                  <div className="flex items-center gap-2 pt-1 animate-in fade-in">
                    <input
                      type="url"
                      value={customPhotoUrl}
                      onChange={(e) => setCustomPhotoUrl(e.target.value)}
                      placeholder="Paste your Gmail photo URL (https://lh3.googleusercontent.com/...)"
                      className="flex-1 h-7 px-2.5 rounded-lg bg-white border border-slate-200 text-xs text-slate-800 placeholder-slate-400 focus:outline-none focus:border-blue-500 font-mono"
                    />
                    <button
                      type="button"
                      onClick={handleSavePhotoUrl}
                      disabled={!customPhotoUrl.trim() || isUploading}
                      className="h-7 px-2.5 rounded-lg bg-blue-600 hover:bg-blue-700 text-white text-xs font-semibold disabled:opacity-40 cursor-pointer"
                    >
                      Save
                    </button>
                  </div>
                )}

                {photoMessage && (
                  <div className="text-[11px] font-medium text-emerald-700 bg-emerald-50 border border-emerald-200 px-2.5 py-1 rounded-md flex items-center gap-1.5">
                    <CheckCircle2 size={12} className="text-emerald-600 shrink-0" />
                    <span>{photoMessage}</span>
                  </div>
                )}
              </div>

              {/* Change User / Switch Gmail Section */}
              <div className="p-3.5 rounded-xl bg-slate-50 border border-slate-200/90 space-y-2.5">
                <div className="flex items-center justify-between">
                  <div className="flex items-center gap-1.5">
                    <User size={13} className="text-blue-600" />
                    <span className="text-xs font-bold text-slate-800">Change User / Switch Gmail</span>
                  </div>
                  <span className="text-[10px] text-slate-400 font-mono">Syncs Profile Pic</span>
                </div>
                <p className="text-[11px] text-slate-500">
                  Switch the active account by typing a Gmail address. If you enter your Gmail, your authentic profile picture will display immediately across the entire app.
                </p>

                {/* Quick Switch Badges */}
                <div className="flex items-center gap-1.5 flex-wrap pt-0.5">
                  <span className="text-[10px] text-slate-400 font-medium">Quick switch:</span>
                  <button
                    type="button"
                    onClick={() => handleSwitchUser("dhanushbs47@gmail.com")}
                    disabled={isSwitchingUser || adminEmail === "dhanushbs47@gmail.com"}
                    className={clsx(
                      "px-2.5 py-1 rounded-lg text-xs font-mono border transition-all cursor-pointer flex items-center gap-1.5",
                      adminEmail === "dhanushbs47@gmail.com"
                        ? "bg-blue-50 border-blue-300 text-blue-700 font-bold shadow-2xs"
                        : "bg-white hover:bg-slate-100 border-slate-200 text-slate-700 shadow-2xs"
                    )}
                  >
                    <span>dhanushbs47@gmail.com</span>
                    <span className="text-[9px] px-1 py-0.2 bg-emerald-100 text-emerald-800 rounded font-sans font-semibold">Real Photo</span>
                  </button>
                  <button
                    type="button"
                    onClick={() => handleSwitchUser("admin@appshield.ai")}
                    disabled={isSwitchingUser || adminEmail === "admin@appshield.ai"}
                    className={clsx(
                      "px-2.5 py-1 rounded-lg text-xs font-mono border transition-all cursor-pointer",
                      adminEmail === "admin@appshield.ai"
                        ? "bg-blue-50 border-blue-300 text-blue-700 font-bold shadow-2xs"
                        : "bg-white hover:bg-slate-100 border-slate-200 text-slate-700 shadow-2xs"
                    )}
                  >
                    admin@appshield.ai
                  </button>
                </div>

                {/* Custom Gmail Input */}
                <div className="flex items-center gap-2 pt-1">
                  <div className="relative flex-1">
                    <Mail size={13} className="absolute left-2.5 top-2.5 text-slate-400" />
                    <input
                      type="email"
                      value={switchEmail}
                      onChange={(e) => setSwitchEmail(e.target.value)}
                      placeholder="Enter Gmail (e.g. dhanushbs47@gmail.com)"
                      className="w-full h-8 pl-8 pr-2.5 rounded-lg bg-white border border-slate-200 text-xs text-slate-800 placeholder-slate-400 focus:outline-none focus:border-blue-500 font-mono"
                      onKeyDown={(e) => {
                        if (e.key === "Enter" && switchEmail.trim()) {
                          handleSwitchUser(switchEmail);
                        }
                      }}
                    />
                  </div>
                  <button
                    type="button"
                    onClick={() => handleSwitchUser(switchEmail)}
                    disabled={!switchEmail.trim() || isSwitchingUser}
                    className="h-8 px-3 rounded-lg bg-blue-600 hover:bg-blue-700 text-white text-xs font-semibold disabled:opacity-40 transition-colors cursor-pointer shrink-0 shadow-2xs flex items-center gap-1.5"
                  >
                    {isSwitchingUser ? <RotateCw size={12} className="animate-spin" /> : null}
                    <span>{isSwitchingUser ? "Switching..." : "Switch User"}</span>
                  </button>
                </div>
              </div>

              <div className="space-y-2 text-xs">
                <div className="p-2.5 rounded-lg bg-slate-50 border border-slate-200 flex items-center justify-between">
                  <span className="text-slate-500">Stored Email ID</span>
                  <span className="text-slate-900 font-mono font-semibold flex items-center gap-1.5">
                    <span className="w-1.5 h-1.5 rounded-full bg-emerald-500" />
                    {adminEmail}
                  </span>
                </div>
                <div className="p-2.5 rounded-lg bg-slate-50 border border-slate-200 flex items-center justify-between">
                  <span className="text-slate-500">Username</span>
                  <span className="text-slate-900 font-mono font-bold">{adminUser}</span>
                </div>
                <div className="p-2.5 rounded-lg bg-slate-50 border border-slate-200 flex items-center justify-between">
                  <span className="text-slate-500">Assigned Clearance</span>
                  <span className="text-blue-600 font-mono font-bold">{adminRole}</span>
                </div>
                <div className="p-2.5 rounded-lg bg-slate-50 border border-slate-200 flex items-center justify-between">
                  <span className="text-slate-500">Persistence Store</span>
                  <span className="text-emerald-700 font-mono text-[11px] font-semibold">mongodb://localhost:27017/users</span>
                </div>
              </div>
            </div>
          </div>

        </div>
      </main>
    </div>
  );
}
