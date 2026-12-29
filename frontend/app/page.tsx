"use client";

import { useEffect } from "react";
import { useRouter } from "next/navigation";
import { api } from "@/lib/api";

export default function Home() {
  const router = useRouter();

  useEffect(() => {
    try {
      router.prefetch("/dashboard");
      router.prefetch("/login");
    } catch {}

    if (api.isAdminAuthenticated()) {
      router.replace("/dashboard");
    } else {
      router.replace("/login");
    }
  }, [router]);

  return (
    <div className="min-h-screen bg-[#f8fafc] flex items-center justify-center text-sm font-mono text-slate-400">
      Initializing AppShield AI...
    </div>
  );
}
