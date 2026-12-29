import type { Metadata } from "next";
import { Suspense } from "react";
import { Inter, JetBrains_Mono } from "next/font/google";
import "./globals.css";
import AuthGate from "@/components/AuthGate";
import AppShell from "@/components/AppShell";

const inter = Inter({
  subsets: ["latin"],
  variable: "--font-inter",
  display: "swap",
});

const jetbrainsMono = JetBrains_Mono({
  subsets: ["latin"],
  variable: "--font-mono",
  display: "swap",
});

export const metadata: Metadata = {
  title: "AppShield AI — Fraud Detection Platform",
  description: "AI-powered Android application fraud detection platform",
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en" className={`${inter.variable} ${jetbrainsMono.variable}`}>
      <body className="font-sans bg-[#f8fafc] text-slate-900 antialiased selection:bg-blue-600 selection:text-white min-h-screen">
        <Suspense
          fallback={
            <div className="min-h-screen bg-[#f8fafc] flex items-center justify-center text-xs font-mono text-slate-400">
              Initializing AppShield AI...
            </div>
          }
        >
          <AuthGate>
            <AppShell>{children}</AppShell>
          </AuthGate>
        </Suspense>
      </body>
    </html>
  );
}
