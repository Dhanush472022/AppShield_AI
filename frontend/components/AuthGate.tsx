"use client";

import { useEffect, useState } from "react";
import { usePathname, useRouter, useSearchParams } from "next/navigation";
import { Shield } from "lucide-react";
import { api } from "@/lib/api";

function getSafeNextPath(raw: string | null): string {
  if (!raw) return "/dashboard";
  const trimmed = raw.trim();
  if (trimmed.startsWith("/") && !trimmed.startsWith("//") && !trimmed.startsWith("/\\")) {
    return trimmed;
  }
  return "/dashboard";
}

export default function AuthGate({ children }: { children: React.ReactNode }) {
  const router = useRouter();
  const pathname = usePathname();
  const searchParams = useSearchParams();
  const isLogin = pathname === "/login" || pathname === "/signup";
  const [authorized, setAuthorized] = useState<boolean>(false);

  useEffect(() => {
    let active = true;
    const authenticated = api.isAdminAuthenticated();
    const next = getSafeNextPath(searchParams.get("next"));
    const hasPendingOAuth = Boolean(
      searchParams.get("oauth_code") || searchParams.get("token")
    );

    if (!authenticated && !isLogin) {
      setAuthorized(false);
      router.replace(`/login?next=${encodeURIComponent(pathname || "/dashboard")}`);
      return;
    }

    if (authenticated && isLogin && !hasPendingOAuth) {
      setAuthorized(false);
      router.replace(next);
      return;
    }

    setAuthorized(true);

    // Verify stored token against backend; if backend returns 401, handle() clears it and we redirect.
    if (authenticated && !isLogin) {
      api
        .getCurrentUser(false)
        .then(() => {
          if (active && !api.isAdminAuthenticated()) {
            setAuthorized(false);
            router.replace(`/login?next=${encodeURIComponent(pathname || "/dashboard")}`);
          }
        })
        .catch(() => {
          // Ignore transient offline/network errors while backend is booting
        });
    }

    return () => {
      active = false;
    };
  }, [pathname, searchParams, router, isLogin]);

  if (!isLogin && !authorized) {
    return (
      <div className="min-h-screen bg-[#f8fafc] flex flex-col items-center justify-center gap-3">
        <div className="w-9 h-9 rounded-xl bg-blue-600 text-white flex items-center justify-center shadow-sm">
          <Shield size={18} className="animate-pulse" />
        </div>
        <span className="text-xs font-medium text-slate-500 font-mono">
          Loading AppShield AI workspace...
        </span>
      </div>
    );
  }

  return <>{children}</>;
}
