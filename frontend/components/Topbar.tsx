"use client";
import { useMemo, useState, useEffect, useRef } from "react";
import { useRouter } from "next/navigation";
import { ChevronDown } from "lucide-react";
import { api, getEmailInitials } from "@/lib/api";

let lastTopbarProfile: any = null;
let lastTopbarEngineLabel: string = "Engine v0.1.0 (Active)";

export default function Topbar({
  title,
  subtitle,
}: {
  title: string;
  subtitle: string;
  icon?: React.ReactNode;
}) {
  const router = useRouter();
  const menuRef = useRef<HTMLDivElement>(null);
  const [menuOpen, setMenuOpen] = useState(false);
  const [mounted, setMounted] = useState(false);

  const [profile, setProfileState] = useState<{
    email?: string;
    fullName?: string;
    username?: string;
    avatarUrl?: string;
    role?: string;
  } | null>(lastTopbarProfile);

  const setProfile = (val: any) => {
    lastTopbarProfile = val;
    setProfileState(val);
  };

  const reloadProfile = () => {
    if (!api.isAdminAuthenticated()) {
      setProfile(null);
      return;
    }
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
        } else {
          setProfile(null);
        }
      })
      .catch(() => {
        setProfile(null);
      });
  };

  useEffect(() => {
    setMounted(true);
    reloadProfile();

    const handleUserChanged = () => reloadProfile();
    const handleOutsideClick = (e: MouseEvent) => {
      if (menuRef.current && !menuRef.current.contains(e.target as Node)) {
        setMenuOpen(false);
      }
    };
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        setMenuOpen(false);
      } else if ((e.ctrlKey || e.metaKey) && e.key === ",") {
        e.preventDefault();
        setMenuOpen(false);
        router.push("/settings");
      }
    };

    window.addEventListener("appshield_user_changed", handleUserChanged);
    document.addEventListener("mousedown", handleOutsideClick);
    window.addEventListener("keydown", handleKeyDown);
    return () => {
      window.removeEventListener("appshield_user_changed", handleUserChanged);
      document.removeEventListener("mousedown", handleOutsideClick);
      window.removeEventListener("keydown", handleKeyDown);
    };
  }, [router]);

  const adminName = useMemo(() => {
    if (profile?.fullName) return profile.fullName;
    if (profile?.username) return profile.username;
    if (!mounted) return "Admin";
    return api.adminFullName?.() || api.adminUsername() || "Admin";
  }, [mounted, profile]);

  const adminEmail = useMemo(() => {
    if (profile?.email) return profile.email;
    if (!mounted) return null;
    return api.adminEmail?.() || null;
  }, [mounted, profile]);

  const adminRole = useMemo(() => {
    if (profile?.role) {
      return profile.role === "super_admin" || profile.role === "admin"
        ? "Administrator"
        : "User";
    }
    if (!mounted) return "User";
    return api.adminRole() || "User";
  }, [mounted, profile]);

  const initials = useMemo(() => {
    return getEmailInitials(adminEmail, adminName);
  }, [adminName, adminEmail]);

  const [engineLabel, setEngineLabelState] = useState<string>(lastTopbarEngineLabel);

  const setEngineLabel = (val: string) => {
    lastTopbarEngineLabel = val;
    setEngineLabelState(val);
  };

  useEffect(() => {
    api.getSystemHealth?.()
      .then((h: any) => {
        if (h?.version) {
          setEngineLabel(`Engine v${h.version} (Active)`);
        } else if (h?.heuristics_engine) {
          setEngineLabel(`${h.heuristics_engine} (Active)`);
        }
      })
      .catch(() => {});
  }, []);

  return (
    <header className="h-14 px-6 border-b border-slate-200/80 bg-white flex items-center justify-between sticky top-0 z-20">
      {/* Title & Section Breadcrumb */}
      <div className="flex items-center gap-3">
        <div>
          <h1 className="text-sm font-bold text-slate-900 leading-tight tracking-tight">{title}</h1>
          <p className="text-[11px] text-slate-500 font-medium leading-none mt-0.5">{subtitle}</p>
        </div>
      </div>

      {/* Right Controls */}
      <div className="flex items-center gap-2.5">
        {/* Telemetry pill */}
        <div className="hidden sm:flex items-center gap-1.5 px-2.5 py-1 rounded-md bg-slate-50 border border-slate-200 text-[11px] font-mono text-slate-600">
          <span className="w-1.5 h-1.5 rounded-full bg-emerald-500 animate-pulse" />
          <span>{engineLabel}</span>
        </div>

        {/* User Menu */}
        <div ref={menuRef} className="relative">
          <button
            type="button"
            onClick={() => setMenuOpen((v) => !v)}
            className="flex items-center gap-2 p-1 pr-2.5 rounded-lg hover:bg-slate-50 border border-slate-200 transition-colors cursor-pointer"
            title={adminEmail ? `${adminName} (${adminEmail})` : adminName}
          >
            <div
              className="w-6 h-6 rounded-md bg-blue-50 border border-blue-200 text-blue-700 flex items-center justify-center font-bold font-mono text-[10px]"
              suppressHydrationWarning
            >
              {initials}
            </div>
            <span className="text-xs font-semibold text-slate-800" suppressHydrationWarning>
              {adminName}
            </span>
            <ChevronDown size={12} className="text-slate-400" />
          </button>

          {menuOpen && (
            <div className="absolute right-0 mt-1.5 w-60 bg-white border border-slate-200 rounded-xl p-1.5 z-50 shadow-dropdown animate-in fade-in zoom-in-95">
              <div className="px-3 py-2.5 border-b border-slate-100 flex items-center gap-2.5">
                <div className="w-9 h-9 rounded-lg bg-blue-50 border border-blue-200 text-blue-700 flex items-center justify-center font-bold font-mono text-xs shrink-0">
                  {initials}
                </div>
                <div className="min-w-0 flex-1">
                  <div className="text-xs font-semibold text-slate-900 truncate" suppressHydrationWarning>
                    {adminName}
                  </div>
                  {adminEmail && (
                    <div className="text-[10px] text-slate-500 font-mono truncate" suppressHydrationWarning title={adminEmail}>
                      {adminEmail}
                    </div>
                  )}
                  <span className="inline-block mt-0.5 px-1.5 py-0.5 rounded text-[9px] font-mono font-semibold uppercase tracking-wider bg-slate-100 text-slate-600 border border-slate-200">
                    {adminRole}
                  </span>
                </div>
              </div>
              <button
                type="button"
                onClick={() => {
                  setMenuOpen(false);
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
                  api.logoutAdmin();
                  setMenuOpen(false);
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
  );
}
