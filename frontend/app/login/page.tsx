"use client";

import React, { Suspense, useEffect, useMemo, useRef, useState } from "react";
import { useRouter, useSearchParams } from "next/navigation";
import {
  AlertTriangle,
  ArrowLeft,
  ArrowRight,
  Check,
  CheckCircle2,
  Eye,
  EyeOff,
  KeyRound,
  Lock,
  Mail,
  Shield,
  ShieldCheck,
  User,
} from "lucide-react";
import clsx from "clsx";
import { api } from "@/lib/api";

/* ─── Password Strength Evaluation ─────────────────────────────── */
interface PasswordStrengthReport {
  minLength: boolean;
  hasUpper: boolean;
  hasLower: boolean;
  hasNumber: boolean;
  hasSpecial: boolean;
  score: number;
  isStrong: boolean;
  label: string;
  barColor: string;
  textColor: string;
}

function evaluatePasswordStrength(pwd: string): PasswordStrengthReport {
  const safe = pwd || "";
  const minLength = safe.length >= 8;
  const hasUpper = /[A-Z]/.test(safe);
  const hasLower = /[a-z]/.test(safe);
  const hasNumber = /[0-9]/.test(safe);
  const hasSpecial = /[!@#$%^&*()_+\-=\[\]{}|;:,.<>?/~`'\"\\^]/.test(safe);

  const score = [minLength, hasUpper, hasLower, hasNumber, hasSpecial].filter(Boolean).length;
  const isStrong = score === 5;

  let label = "Very Weak";
  let barColor = "bg-rose-500";
  let textColor = "text-rose-600";

  if (score === 5) {
    label = "Strong";
    barColor = "bg-emerald-500";
    textColor = "text-emerald-600";
  } else if (score === 4) {
    label = "Good";
    barColor = "bg-teal-500";
    textColor = "text-teal-600";
  } else if (score === 3) {
    label = "Fair";
    barColor = "bg-amber-500";
    textColor = "text-amber-600";
  } else if (score >= 1) {
    label = "Weak";
    barColor = "bg-orange-500";
    textColor = "text-orange-600";
  }

  return {
    minLength,
    hasUpper,
    hasLower,
    hasNumber,
    hasSpecial,
    score,
    isStrong,
    label,
    barColor,
    textColor,
  };
}

function PasswordChecklist({ password }: { password: string }) {
  const strength = evaluatePasswordStrength(password);
  const rules = [
    { key: "len", met: strength.minLength, text: "8+ chars" },
    { key: "up", met: strength.hasUpper, text: "A–Z" },
    { key: "low", met: strength.hasLower, text: "a–z" },
    { key: "num", met: strength.hasNumber, text: "0–9" },
    { key: "sym", met: strength.hasSpecial, text: "Symbol" },
  ];

  return (
    <div className="mt-2 space-y-1.5">
      {password && (
        <div className="flex items-center justify-between text-[11px]">
          <div className="flex items-center gap-1">
            {[1, 2, 3, 4, 5].map((idx) => (
              <span
                key={idx}
                className={clsx(
                  "h-1 w-6 rounded-full transition-all duration-200",
                  strength.score >= idx ? strength.barColor : "bg-slate-200"
                )}
              />
            ))}
          </div>
          <span className={clsx("text-[11px] font-semibold font-mono", strength.textColor)}>
            {strength.label}
          </span>
        </div>
      )}
      <div className="flex flex-wrap gap-1.5">
        {rules.map((rule) => (
          <span
            key={rule.key}
            className={clsx(
              "inline-flex items-center gap-1 px-2 py-0.5 rounded-md text-[10px] font-mono border transition-colors",
              rule.met
                ? "bg-emerald-50 text-emerald-700 border-emerald-200 font-semibold"
                : "bg-slate-50 text-slate-500 border-slate-200"
            )}
          >
            {rule.met && <Check size={10} strokeWidth={2.5} />}
            <span>{rule.text}</span>
          </span>
        ))}
      </div>
    </div>
  );
}

/* ─── Google Icon ─────────────────────────────────────────────── */
function GoogleIcon() {
  return (
    <svg width="17" height="17" viewBox="0 0 48 48" aria-hidden>
      <path
        fill="#EA4335"
        d="M24 9.5c3.54 0 6.71 1.22 9.21 3.6l6.85-6.85C35.9 2.38 30.47 0 24 0 14.66 0 6.51 5.38 2.56 13.22l7.98 6.19C12.43 13.72 17.74 9.5 24 9.5z"
      />
      <path
        fill="#4285F4"
        d="M46.98 24.55c0-1.57-.15-3.09-.38-4.55H24v9.02h12.94c-.58 2.96-2.26 5.48-4.78 7.18l7.73 6c4.51-4.18 7.09-10.36 7.09-17.65z"
      />
      <path
        fill="#FBBC05"
        d="M10.53 28.59c-.48-1.45-.76-2.99-.76-4.59s.27-3.14.76-4.59l-7.98-6.19C.92 16.46 0 20.12 0 24c0 3.88.92 7.54 2.56 10.78l7.97-6.19z"
      />
      <path
        fill="#34A853"
        d="M24 48c6.48 0 11.93-2.13 15.89-5.81l-7.73-6c-2.15 1.45-4.92 2.3-8.16 2.3-6.26 0-11.57-4.22-13.47-9.91l-7.98 6.19C6.51 42.62 14.66 48 24 48z"
      />
    </svg>
  );
}

type AuthMode =
  | "login"
  | "signup"
  | "forgot_email"
  | "forgot_verify"
  | "forgot_reset"
  | "forgot_success";

function sanitizeNextPath(raw: string | null): string {
  if (!raw || typeof raw !== "string") return "/dashboard";
  const trimmed = raw.trim();
  if (!trimmed.startsWith("/") || trimmed.startsWith("//") || trimmed.startsWith("/\\")) {
    return "/dashboard";
  }
  return trimmed;
}

/* ─── Login Workspace Content ─────────────────────────────────── */
function LoginPageContent() {
  const router = useRouter();
  const searchParams = useSearchParams();
  const nextPath = useMemo(() => sanitizeNextPath(searchParams.get("next")), [searchParams]);

  const [mode, setMode] = useState<AuthMode>("login");

  // Credentials & Signup state
  const [fullName, setFullName] = useState("");
  const [usernameOrEmail, setUsernameOrEmail] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [rememberMe, setRememberMe] = useState(false);

  // Recovery / OTP state
  const [forgotEmail, setForgotEmail] = useState("");
  const [otpDigits, setOtpDigits] = useState<string[]>(["", "", "", "", "", ""]);
  const [verifiedResetToken, setVerifiedResetToken] = useState<string | null>(null);
  const [newPassword, setNewPassword] = useState("");
  const [confirmNewPassword, setConfirmNewPassword] = useState("");
  const [resendCooldown, setResendCooldown] = useState(0);

  // UI & telemetry state
  const [showPassword, setShowPassword] = useState(false);
  const [showConfirmPassword, setShowConfirmPassword] = useState(false);
  const [showNewPassword, setShowNewPassword] = useState(false);
  const [showConfirmNewPassword, setShowConfirmNewPassword] = useState(false);
  const [capsLockOn, setCapsLockOn] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [redirecting, setRedirecting] = useState(false);
  const [lockoutSeconds, setLockoutSeconds] = useState(0);
  const [error, setError] = useState<string | null>(null);
  const [infoMessage, setInfoMessage] = useState<string | null>(null);
  const [systemTelemetry, setSystemTelemetry] = useState<{
    googleOAuthEnabled: boolean | null;
  }>({
    googleOAuthEnabled: null,
  });

  const loginPasswordRef = useRef<HTMLInputElement>(null);
  const otpInputRefs = useRef<Array<HTMLInputElement | null>>([]);
  const oauthHandledRef = useRef(false);

  const otpCode = otpDigits.join("");

  // Build Google OAuth endpoint dynamically with origin and next destination
  const [browserOrigin, setBrowserOrigin] = useState("");
  useEffect(() => {
    if (typeof window !== "undefined") {
      setBrowserOrigin(window.location.origin);
    }
  }, []);

  const googleOAuthHref = useMemo(() => {
    const baseUrl =
      process.env.NEXT_PUBLIC_GOOGLE_OAUTH_URL ||
      `${(process.env.NEXT_PUBLIC_API_URL || "http://127.0.0.1:8000").replace("localhost", "127.0.0.1")}/api/auth/google`;
    const qs = new URLSearchParams();
    if (browserOrigin) qs.set("origin", browserOrigin);
    if (nextPath && nextPath !== "/dashboard") qs.set("next", nextPath);
    const query = qs.toString();
    return query ? `${baseUrl}${baseUrl.includes("?") ? "&" : "?"}${query}` : baseUrl;
  }, [browserOrigin, nextPath]);

  // Lightweight background health probe (status pill + Google OAuth availability)
  useEffect(() => {
    let active = true;
    api
      .health(false)
      .then((res) => {
        if (!active || !res) return;
        setSystemTelemetry({
          googleOAuthEnabled:
            typeof res?.google_oauth_enabled === "boolean" ? res.google_oauth_enabled : null,
        });
      })
      .catch(() => {
        if (!active) return;
        setSystemTelemetry((prev) => ({ ...prev }));
      });
    return () => {
      active = false;
    };
  }, []);

  // Prefetch destination routes and handle Google OAuth callback (?oauth_code= / ?token= / ?error=)
  useEffect(() => {
    try {
      router.prefetch(nextPath);
      router.prefetch("/dashboard");
    } catch {}

    if (oauthHandledRef.current || typeof window === "undefined") return;
    const params = new URLSearchParams(window.location.search);
    const oauthCode = params.get("oauth_code");
    const legacyToken = params.get("token");
    const oauthError = params.get("error");
    const callbackNext = sanitizeNextPath(params.get("next"));

    if (oauthError) {
      oauthHandledRef.current = true;
      setError(oauthError);
      const cleanUrl =
        callbackNext !== "/dashboard"
          ? `${window.location.pathname}?next=${encodeURIComponent(callbackNext)}`
          : window.location.pathname;
      window.history.replaceState({}, "", cleanUrl);
      return;
    }

    if (oauthCode) {
      oauthHandledRef.current = true;
      setRedirecting(true);
      setSubmitting(true);
      const shouldRemember = window.sessionStorage.getItem("appshield_oauth_remember") === "1";
      window.sessionStorage.removeItem("appshield_oauth_remember");
      window.history.replaceState({}, "", window.location.pathname);
      api
        .exchangeGoogleOAuthCode(oauthCode, shouldRemember)
        .then(() => {
          router.replace(callbackNext);
        })
        .catch((err: any) => {
          setRedirecting(false);
          setSubmitting(false);
          setError(err?.message || "Google sign-in verification failed. Please try again.");
        });
      return;
    }

    if (legacyToken) {
      oauthHandledRef.current = true;
      setRedirecting(true);
      const shouldRemember = window.sessionStorage.getItem("appshield_oauth_remember") === "1";
      window.sessionStorage.removeItem("appshield_oauth_remember");
      api.invalidateAllCaches();
      if (shouldRemember) {
        window.localStorage.setItem("appshield_admin_token", legacyToken);
        window.sessionStorage.removeItem("appshield_admin_token");
      } else {
        window.sessionStorage.setItem("appshield_admin_token", legacyToken);
        window.localStorage.removeItem("appshield_admin_token");
      }
      window.sessionStorage.removeItem("appshield_logged_out");
      window.dispatchEvent(new Event("appshield_user_changed"));
      window.history.replaceState({}, "", window.location.pathname);
      router.replace(callbackNext);
    }
  }, [nextPath, router]);

  // Resend cooldown timer
  useEffect(() => {
    if (resendCooldown <= 0) return;
    const timer = setInterval(() => {
      setResendCooldown((prev) => (prev > 0 ? prev - 1 : 0));
    }, 1000);
    return () => clearInterval(timer);
  }, [resendCooldown]);

  // Login rate-limit lockout timer
  useEffect(() => {
    if (lockoutSeconds <= 0) return;
    const timer = setInterval(() => {
      setLockoutSeconds((prev) => (prev > 0 ? prev - 1 : 0));
    }, 1000);
    return () => clearInterval(timer);
  }, [lockoutSeconds]);

  function handlePasswordKeyState(e: React.KeyboardEvent<HTMLInputElement>) {
    if (typeof e.getModifierState === "function") {
      setCapsLockOn(e.getModifierState("CapsLock"));
    }
  }

  function clearFeedback() {
    if (error) setError(null);
    if (infoMessage) setInfoMessage(null);
  }

  function switchMode(target: AuthMode) {
    setMode(target);
    setError(null);
    setInfoMessage(null);
    setShowPassword(false);
    setShowConfirmPassword(false);
    setShowNewPassword(false);
    setShowConfirmNewPassword(false);
    setCapsLockOn(false);
  }

  function startForgotPassword() {
    setError(null);
    setInfoMessage(null);
    setOtpDigits(["", "", "", "", "", ""]);
    setVerifiedResetToken(null);
    setNewPassword("");
    setConfirmNewPassword("");
    if (usernameOrEmail.includes("@")) {
      setForgotEmail(usernameOrEmail.trim());
    }
    switchMode("forgot_email");
  }

  async function handleAuthSubmit(event: React.FormEvent) {
    event.preventDefault();
    if (lockoutSeconds > 0 || submitting) return;
    setError(null);
    setInfoMessage(null);

    if (mode === "login") {
      if (!usernameOrEmail.trim()) {
        setError("Please enter your email address or username.");
        return;
      }
      if (!password) {
        setError("Please enter your password.");
        return;
      }
    } else if (mode === "signup") {
      if (!fullName.trim()) {
        setError("Please enter your full name.");
        return;
      }
      const cleanEmail = email.trim().toLowerCase();
      if (!cleanEmail || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(cleanEmail)) {
        setError("Please enter a valid email address.");
        return;
      }
      const strength = evaluatePasswordStrength(password);
      if (!strength.isStrong) {
        setError("Password must meet all 5 requirements (8+ chars, uppercase, lowercase, number, and symbol).");
        return;
      }
      if (password !== confirmPassword) {
        setError("Passwords do not match.");
        return;
      }
    }

    setSubmitting(true);
    try {
      if (mode === "signup") {
        await api.signup(fullName.trim(), email.trim().toLowerCase(), password, rememberMe);
      } else {
        await api.loginAdmin(usernameOrEmail.trim(), password, rememberMe);
      }
      setRedirecting(true);
      router.replace(nextPath);
    } catch (submitError: any) {
      if (submitError?.status === 429) {
        const waitSec = Number(submitError?.retryAfter || 60);
        setLockoutSeconds(waitSec);
      }
      setError(submitError?.message || "Authentication failed. Please check your credentials.");
      setRedirecting(false);
      setSubmitting(false);
    }
  }

  async function handleSendOtp(e?: React.FormEvent) {
    if (e) e.preventDefault();
    setError(null);
    setInfoMessage(null);
    const clean = forgotEmail.trim().toLowerCase();
    if (!clean || !clean.includes("@")) {
      setError("Please enter a valid email address.");
      return;
    }

    setSubmitting(true);
    try {
      const res = await api.forgotPasswordSendOtp(clean);
      setOtpDigits(["", "", "", "", "", ""]);
      setVerifiedResetToken(null);
      setInfoMessage(res?.message || `A 6-digit verification code was dispatched to ${clean}.`);
      setMode("forgot_verify");
      setResendCooldown(60);
      setTimeout(() => otpInputRefs.current[0]?.focus(), 50);
    } catch (err: any) {
      setError(err?.message || "Could not send verification code. Check your email and try again.");
    } finally {
      setSubmitting(false);
    }
  }

  async function handleVerifyOtpSubmit(e?: React.FormEvent, overrideCode?: string) {
    if (e) e.preventDefault();
    setError(null);
    setInfoMessage(null);
    const cleanOtp = (overrideCode ?? otpCode).trim().replace(/\s+/g, "");
    if (cleanOtp.length !== 6) {
      setError("Please enter all 6 digits of your verification code.");
      return;
    }

    setSubmitting(true);
    try {
      const res = await api.forgotPasswordVerifyOtp(forgotEmail.trim().toLowerCase(), cleanOtp);
      setVerifiedResetToken(res?.reset_token || null);
      setMode("forgot_reset");
      setInfoMessage("Code verified. Create your new strong password below.");
    } catch (err: any) {
      setError(err?.message || "Invalid or expired verification code.");
    } finally {
      setSubmitting(false);
    }
  }

  async function handleCompleteReset(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setInfoMessage(null);

    const strength = evaluatePasswordStrength(newPassword);
    if (!strength.isStrong) {
      setError("New password must satisfy all 5 complexity rules.");
      return;
    }
    if (newPassword !== confirmNewPassword) {
      setError("Passwords do not match.");
      return;
    }

    setSubmitting(true);
    try {
      await api.forgotPasswordReset({
        email: forgotEmail.trim().toLowerCase(),
        otp: otpCode,
        new_password: newPassword,
        reset_token: verifiedResetToken || undefined,
      });
      setMode("forgot_success");
      setNewPassword("");
      setConfirmNewPassword("");
      setVerifiedResetToken(null);
    } catch (err: any) {
      setError(err?.message || "Password reset failed. Please verify your OTP session and try again.");
    } finally {
      setSubmitting(false);
    }
  }

  function handleOtpDigitChange(index: number, rawVal: string) {
    clearFeedback();
    const digitsOnly = rawVal.replace(/\D/g, "");
    if (!digitsOnly) {
      const updated = [...otpDigits];
      updated[index] = "";
      setOtpDigits(updated);
      return;
    }

    if (digitsOnly.length > 1) {
      const updated = [...otpDigits];
      for (let i = 0; i < 6; i++) {
        updated[i] = digitsOnly[i] || "";
      }
      setOtpDigits(updated);
      const nextIdx = Math.min(digitsOnly.length, 5);
      otpInputRefs.current[nextIdx]?.focus();
      if (digitsOnly.length >= 6) {
        void handleVerifyOtpSubmit(undefined, updated.join(""));
      }
      return;
    }

    const updated = [...otpDigits];
    updated[index] = digitsOnly;
    setOtpDigits(updated);
    if (index < 5) {
      otpInputRefs.current[index + 1]?.focus();
    }
  }

  function handleOtpKeyDown(index: number, e: React.KeyboardEvent<HTMLInputElement>) {
    if (e.key === "Backspace" && !otpDigits[index] && index > 0) {
      otpInputRefs.current[index - 1]?.focus();
    } else if (e.key === "ArrowLeft" && index > 0) {
      otpInputRefs.current[index - 1]?.focus();
    } else if (e.key === "ArrowRight" && index < 5) {
      otpInputRefs.current[index + 1]?.focus();
    }
  }

  function handleOtpPaste(e: React.ClipboardEvent<HTMLInputElement>) {
    const pasted = e.clipboardData.getData("text").replace(/\D/g, "").slice(0, 6);
    if (!pasted) return;
    e.preventDefault();
    const updated = Array.from({ length: 6 }, (_, i) => pasted[i] || "");
    setOtpDigits(updated);
    otpInputRefs.current[Math.min(pasted.length, 5)]?.focus();
    if (pasted.length === 6) {
      void handleVerifyOtpSubmit(undefined, pasted);
    }
  }

  const passwordsMatchSignup =
    confirmPassword.length > 0 && password === confirmPassword;
  const passwordsMatchReset =
    confirmNewPassword.length > 0 && newPassword === confirmNewPassword;

  return (
    <main className="min-h-screen w-full flex flex-col items-center justify-center bg-[#f8fafc] text-slate-900 px-4 py-8 sm:px-6 relative overflow-x-hidden">
      {/* Subtle Light Grid & Soft Ambient Glow */}
      <div
        aria-hidden
        className="pointer-events-none fixed inset-0 opacity-45"
        style={{
          backgroundImage:
            "radial-gradient(#cbd5e1 1px, transparent 1px)",
          backgroundSize: "24px 24px",
        }}
      />
      <div
        aria-hidden
        className="pointer-events-none fixed -top-32 left-1/2 -translate-x-1/2 w-[560px] h-[360px] rounded-full bg-blue-100/70 blur-3xl"
      />

      {/* ── CENTERED AUTHENTICATION CARD ── */}
      <section className="relative z-10 w-full max-w-[440px] bg-white border border-slate-200/90 rounded-2xl shadow-card p-6 sm:p-8 space-y-6">
        {/* Card Brand Header */}
        <div className="flex items-center gap-2.5 pb-4 border-b border-slate-100">
          <div className="w-9 h-9 rounded-xl bg-blue-600 flex items-center justify-center text-white shadow-sm shrink-0">
            <Shield className="w-4 h-4 fill-white/15" strokeWidth={2.2} />
          </div>
          <div className="leading-tight">
            <div className="flex items-center gap-1.5">
              <span className="font-bold text-base text-slate-900 tracking-tight">AppShield</span>
              <span className="text-[10px] font-mono font-bold bg-blue-50 text-blue-700 px-1.5 py-0.5 rounded border border-blue-200/70">
                AI
              </span>
            </div>
            <p className="text-[11px] font-mono text-slate-400">
              Workspace Authentication
            </p>
          </div>
        </div>

        {/* Center Auth Form Body */}
        <div className="w-full">
          {redirecting ? (
            <div className="py-10 text-center space-y-4">
              <div className="w-12 h-12 rounded-2xl bg-blue-50 border border-blue-200 text-blue-600 flex items-center justify-center mx-auto shadow-sm">
                <ShieldCheck size={24} className="animate-pulse" />
              </div>
              <div className="space-y-1">
                <h1 className="text-lg font-bold text-slate-900">Opening Workspace</h1>
                <p className="text-xs text-slate-500 font-mono">
                  Verifying credentials and loading AppShield AI...
                </p>
              </div>
            </div>
          ) : (
            <div className="space-y-5">
              {/* Heading */}
              <div>
                <h1 className="text-2xl font-bold text-slate-900 tracking-tight">
                  {mode === "login"
                    ? "Sign in to AppShield"
                    : mode === "signup"
                    ? "Create your account"
                    : mode === "forgot_email"
                    ? "Reset your password"
                    : mode === "forgot_verify"
                    ? "Verify your email"
                    : mode === "forgot_reset"
                    ? "Set new password"
                    : "Password updated"}
                </h1>
                <p className="text-xs sm:text-sm text-slate-500 mt-1">
                  {mode === "login"
                    ? "Access your scan workspace, dossiers, and threat copilot."
                    : mode === "signup"
                    ? "Create an analyst account to run and store app inspections."
                    : mode === "forgot_email"
                    ? "Enter your registered email to receive a 6-digit recovery code."
                    : mode === "forgot_verify"
                    ? `Enter the 6-digit verification code sent to ${forgotEmail}.`
                    : mode === "forgot_reset"
                    ? `Choose a strong password for ${forgotEmail}.`
                    : "Your account credentials have been updated."}
                </p>
              </div>

              {/* Segmented Sign In / Create Account Switcher */}
              {(mode === "login" || mode === "signup") && (
                <div
                  role="tablist"
                  aria-label="Authentication mode"
                  className="grid grid-cols-2 p-1 rounded-xl bg-slate-100 border border-slate-200/80"
                >
                  <button
                    type="button"
                    role="tab"
                    aria-selected={mode === "login"}
                    onClick={() => switchMode("login")}
                    className={clsx(
                      "py-2 text-xs font-semibold rounded-lg transition-all cursor-pointer",
                      mode === "login"
                        ? "bg-white text-slate-900 shadow-sm border border-slate-200/70"
                        : "text-slate-600 hover:text-slate-900"
                    )}
                  >
                    Sign In
                  </button>
                  <button
                    type="button"
                    role="tab"
                    aria-selected={mode === "signup"}
                    onClick={() => switchMode("signup")}
                    className={clsx(
                      "py-2 text-xs font-semibold rounded-lg transition-all cursor-pointer",
                      mode === "signup"
                        ? "bg-white text-slate-900 shadow-sm border border-slate-200/70"
                        : "text-slate-600 hover:text-slate-900"
                    )}
                  >
                    Create Account
                  </button>
                </div>
              )}

              {/* ── LOGIN / SIGNUP FORMS ── */}
              {mode === "login" || mode === "signup" ? (
                <form onSubmit={handleAuthSubmit} noValidate className="space-y-4">
                  {/* Google OAuth Option */}
                  {systemTelemetry.googleOAuthEnabled === false ? (
                    <div
                      className="w-full h-10 px-3 rounded-xl border border-slate-200 bg-slate-50 text-slate-400 text-xs font-medium flex items-center justify-center gap-2 select-none"
                      title="Set GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET in backend/.env to enable Google Sign-In"
                    >
                      <GoogleIcon />
                      <span>Google Sign-In not configured in .env</span>
                    </div>
                  ) : (
                    <a
                      href={googleOAuthHref}
                      onClick={() => {
                        if (typeof window !== "undefined") {
                          window.sessionStorage.setItem(
                            "appshield_oauth_remember",
                            rememberMe ? "1" : "0"
                          );
                        }
                      }}
                      className="w-full h-11 rounded-xl border border-slate-200 bg-white hover:bg-slate-50 hover:border-slate-300 text-slate-800 text-xs sm:text-sm font-semibold flex items-center justify-center gap-2.5 transition-all shadow-sm"
                    >
                      <GoogleIcon />
                      <span>Continue with Google</span>
                    </a>
                  )}

                  <div className="relative flex items-center py-0.5">
                    <div className="w-full border-t border-slate-200" />
                    <span className="absolute left-1/2 -translate-x-1/2 bg-white px-3 text-[11px] font-mono text-slate-400 uppercase tracking-wider">
                      or with email
                    </span>
                  </div>

                  {mode === "login" ? (
                    <div className="space-y-3.5">
                      <div>
                        <label
                          htmlFor="ag-username-or-email"
                          className="block text-xs font-semibold text-slate-700 mb-1.5"
                        >
                          Email or username
                        </label>
                        <div className="relative">
                          <User
                            size={15}
                            className="absolute left-3.5 top-1/2 -translate-y-1/2 text-slate-400 pointer-events-none"
                          />
                          <input
                            id="ag-username-or-email"
                            type="text"
                            value={usernameOrEmail}
                            onChange={(e) => {
                              setUsernameOrEmail(e.target.value);
                              clearFeedback();
                            }}
                            autoComplete="username"
                            placeholder="analyst@appshield.ai or username"
                            autoFocus
                            required
                            className="w-full h-11 pl-10 pr-4 rounded-xl border border-slate-200 focus:border-blue-500 focus:ring-2 focus:ring-blue-100 text-slate-900 text-sm placeholder:text-slate-400 transition-all outline-none"
                          />
                        </div>
                      </div>

                      <div>
                        <div className="flex items-center justify-between mb-1.5">
                          <label
                            htmlFor="ag-password"
                            className="text-xs font-semibold text-slate-700"
                          >
                            Password
                          </label>
                          <button
                            type="button"
                            className="text-xs font-semibold text-blue-600 hover:text-blue-700 hover:underline cursor-pointer"
                            onClick={startForgotPassword}
                          >
                            Forgot password?
                          </button>
                        </div>
                        <div className="relative">
                          <Lock
                            size={15}
                            className="absolute left-3.5 top-1/2 -translate-y-1/2 text-slate-400 pointer-events-none"
                          />
                          <input
                            ref={loginPasswordRef}
                            id="ag-password"
                            type={showPassword ? "text" : "password"}
                            value={password}
                            onChange={(e) => {
                              setPassword(e.target.value);
                              clearFeedback();
                            }}
                            onKeyDown={handlePasswordKeyState}
                            onKeyUp={handlePasswordKeyState}
                            autoComplete="current-password"
                            placeholder="Enter your password"
                            required
                            className="w-full h-11 pl-10 pr-10 rounded-xl border border-slate-200 focus:border-blue-500 focus:ring-2 focus:ring-blue-100 text-slate-900 text-sm placeholder:text-slate-400 transition-all outline-none"
                          />
                          <button
                            type="button"
                            className="absolute right-3 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-700 transition-colors cursor-pointer"
                            onClick={() => setShowPassword((prev) => !prev)}
                            aria-label={showPassword ? "Hide password" : "Show password"}
                          >
                            {showPassword ? <EyeOff size={17} /> : <Eye size={17} />}
                          </button>
                        </div>
                        {capsLockOn && (
                          <div className="mt-1.5 flex items-center gap-1.5 text-[11px] font-medium text-amber-700">
                            <AlertTriangle size={12} className="shrink-0" />
                            <span>Caps Lock is on</span>
                          </div>
                        )}
                      </div>

                      <div className="flex items-center justify-between pt-0.5">
                        <label className="inline-flex items-center gap-2 text-xs text-slate-600 cursor-pointer select-none">
                          <input
                            type="checkbox"
                            checked={rememberMe}
                            onChange={(e) => setRememberMe(e.target.checked)}
                            className="w-4 h-4 rounded border-slate-300 text-blue-600 focus:ring-blue-500 cursor-pointer"
                          />
                          <span>Keep me signed in</span>
                        </label>
                      </div>
                    </div>
                  ) : (
                    <div className="space-y-3.5">
                      <div>
                        <label
                          htmlFor="ag-fullname"
                          className="block text-xs font-semibold text-slate-700 mb-1.5"
                        >
                          Full name
                        </label>
                        <div className="relative">
                          <User
                            size={15}
                            className="absolute left-3.5 top-1/2 -translate-y-1/2 text-slate-400 pointer-events-none"
                          />
                          <input
                            id="ag-fullname"
                            type="text"
                            value={fullName}
                            onChange={(e) => {
                              setFullName(e.target.value);
                              clearFeedback();
                            }}
                            autoComplete="name"
                            placeholder="Alex Mercer"
                            autoFocus
                            required
                            className="w-full h-11 pl-10 pr-4 rounded-xl border border-slate-200 focus:border-blue-500 focus:ring-2 focus:ring-blue-100 text-slate-900 text-sm placeholder:text-slate-400 transition-all outline-none"
                          />
                        </div>
                      </div>

                      <div>
                        <label
                          htmlFor="ag-signup-email"
                          className="block text-xs font-semibold text-slate-700 mb-1.5"
                        >
                          Email address
                        </label>
                        <div className="relative">
                          <Mail
                            size={15}
                            className="absolute left-3.5 top-1/2 -translate-y-1/2 text-slate-400 pointer-events-none"
                          />
                          <input
                            id="ag-signup-email"
                            type="email"
                            value={email}
                            onChange={(e) => {
                              setEmail(e.target.value);
                              clearFeedback();
                            }}
                            autoComplete="email"
                            placeholder="name@company.com"
                            required
                            className="w-full h-11 pl-10 pr-4 rounded-xl border border-slate-200 focus:border-blue-500 focus:ring-2 focus:ring-blue-100 text-slate-900 text-sm placeholder:text-slate-400 transition-all outline-none"
                          />
                        </div>
                      </div>

                      <div>
                        <label
                          htmlFor="ag-signup-password"
                          className="block text-xs font-semibold text-slate-700 mb-1.5"
                        >
                          Password
                        </label>
                        <div className="relative">
                          <Lock
                            size={15}
                            className="absolute left-3.5 top-1/2 -translate-y-1/2 text-slate-400 pointer-events-none"
                          />
                          <input
                            id="ag-signup-password"
                            type={showPassword ? "text" : "password"}
                            value={password}
                            onChange={(e) => {
                              setPassword(e.target.value);
                              clearFeedback();
                            }}
                            onKeyDown={handlePasswordKeyState}
                            onKeyUp={handlePasswordKeyState}
                            autoComplete="new-password"
                            placeholder="Create a strong password"
                            required
                            className="w-full h-11 pl-10 pr-10 rounded-xl border border-slate-200 focus:border-blue-500 focus:ring-2 focus:ring-blue-100 text-slate-900 text-sm placeholder:text-slate-400 transition-all outline-none"
                          />
                          <button
                            type="button"
                            className="absolute right-3 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-700 transition-colors cursor-pointer"
                            onClick={() => setShowPassword((prev) => !prev)}
                            aria-label={showPassword ? "Hide password" : "Show password"}
                          >
                            {showPassword ? <EyeOff size={17} /> : <Eye size={17} />}
                          </button>
                        </div>
                        {capsLockOn && (
                          <div className="mt-1.5 flex items-center gap-1.5 text-[11px] font-medium text-amber-700">
                            <AlertTriangle size={12} className="shrink-0" />
                            <span>Caps Lock is on</span>
                          </div>
                        )}
                        <PasswordChecklist password={password} />
                      </div>

                      <div>
                        <label
                          htmlFor="ag-confirm-password"
                          className="block text-xs font-semibold text-slate-700 mb-1.5"
                        >
                          Confirm password
                        </label>
                        <div className="relative">
                          <Lock
                            size={15}
                            className="absolute left-3.5 top-1/2 -translate-y-1/2 text-slate-400 pointer-events-none"
                          />
                          <input
                            id="ag-confirm-password"
                            type={showConfirmPassword ? "text" : "password"}
                            value={confirmPassword}
                            onChange={(e) => {
                              setConfirmPassword(e.target.value);
                              clearFeedback();
                            }}
                            autoComplete="new-password"
                            placeholder="Confirm your password"
                            required
                            className="w-full h-11 pl-10 pr-10 rounded-xl border border-slate-200 focus:border-blue-500 focus:ring-2 focus:ring-blue-100 text-slate-900 text-sm placeholder:text-slate-400 transition-all outline-none"
                          />
                          <button
                            type="button"
                            className="absolute right-3 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-700 transition-colors cursor-pointer"
                            onClick={() => setShowConfirmPassword((prev) => !prev)}
                            aria-label={showConfirmPassword ? "Hide confirm password" : "Show confirm password"}
                          >
                            {showConfirmPassword ? <EyeOff size={17} /> : <Eye size={17} />}
                          </button>
                        </div>
                        {confirmPassword.length > 0 && (
                          <p
                            className={clsx(
                              "mt-1 text-[11px] font-medium",
                              passwordsMatchSignup ? "text-emerald-600" : "text-rose-600"
                            )}
                          >
                            {passwordsMatchSignup ? "Passwords match" : "Passwords do not match yet"}
                          </p>
                        )}
                      </div>

                      <label className="inline-flex items-center gap-2 text-xs text-slate-600 cursor-pointer select-none">
                        <input
                          type="checkbox"
                          checked={rememberMe}
                          onChange={(e) => setRememberMe(e.target.checked)}
                          className="w-4 h-4 rounded border-slate-300 text-blue-600 focus:ring-blue-500 cursor-pointer"
                        />
                        <span>Keep me signed in on this device</span>
                      </label>
                    </div>
                  )}

                  {error && (
                    <div
                      className="p-3 rounded-xl bg-rose-50 border border-rose-200 text-rose-800 text-xs font-medium flex items-start gap-2"
                      role="alert"
                    >
                      <AlertTriangle size={14} className="text-rose-600 shrink-0 mt-0.5" />
                      <span className="leading-snug">
                        {lockoutSeconds > 0
                          ? `${error} Retry available in ${lockoutSeconds}s.`
                          : error}
                      </span>
                    </div>
                  )}

                  {infoMessage && (
                    <div className="p-3 rounded-xl bg-blue-50 border border-blue-200 text-blue-900 text-xs font-medium leading-snug">
                      {infoMessage}
                    </div>
                  )}

                  <button
                    id="ag-submit-btn"
                    type="submit"
                    disabled={submitting || lockoutSeconds > 0}
                    className="w-full h-11 rounded-xl bg-blue-600 hover:bg-blue-700 text-white font-semibold text-sm shadow-sm transition-all flex items-center justify-center gap-2 cursor-pointer disabled:opacity-50 disabled:cursor-not-allowed active:scale-[0.99]"
                  >
                    {submitting ? (
                      <>
                        <span className="w-4 h-4 border-2 border-white/30 border-t-white rounded-full animate-spin" />
                        <span>
                          {mode === "login" ? "Signing in..." : "Creating account..."}
                        </span>
                      </>
                    ) : lockoutSeconds > 0 ? (
                      <span>Locked ({lockoutSeconds}s)</span>
                    ) : (
                      <>
                        <span>{mode === "login" ? "Sign In" : "Create Account"}</span>
                        <ArrowRight size={15} />
                      </>
                    )}
                  </button>
                </form>
              ) : mode === "forgot_email" ? (
                /* ────── STEP 1: REQUEST RECOVERY OTP ────── */
                <form onSubmit={handleSendOtp} noValidate className="space-y-4">
                  <div>
                    <label
                      htmlFor="ag-forgot-email"
                      className="block text-xs font-semibold text-slate-700 mb-1.5"
                    >
                      Account email
                    </label>
                    <div className="relative">
                      <Mail
                        size={15}
                        className="absolute left-3.5 top-1/2 -translate-y-1/2 text-slate-400 pointer-events-none"
                      />
                      <input
                        id="ag-forgot-email"
                        type="email"
                        value={forgotEmail}
                        onChange={(e) => {
                          setForgotEmail(e.target.value);
                          clearFeedback();
                        }}
                        autoComplete="email"
                        placeholder="Enter your registered email"
                        required
                        autoFocus
                        className="w-full h-11 pl-10 pr-4 rounded-xl border border-slate-200 focus:border-blue-500 focus:ring-2 focus:ring-blue-100 text-slate-900 text-sm placeholder:text-slate-400 transition-all outline-none"
                      />
                    </div>
                  </div>

                  {error && (
                    <div
                      className="p-3 rounded-xl bg-rose-50 border border-rose-200 text-rose-800 text-xs font-medium flex items-start gap-2"
                      role="alert"
                    >
                      <AlertTriangle size={14} className="text-rose-600 shrink-0 mt-0.5" />
                      <span className="leading-snug">{error}</span>
                    </div>
                  )}

                  <div className="flex items-center justify-between gap-3 pt-1">
                    <button
                      type="button"
                      className="inline-flex items-center gap-1.5 text-xs font-semibold text-slate-600 hover:text-slate-900 px-3 py-2 rounded-lg hover:bg-slate-100 transition-colors cursor-pointer"
                      onClick={() => switchMode("login")}
                    >
                      <ArrowLeft size={14} />
                      <span>Back to sign in</span>
                    </button>

                    <button
                      id="ag-send-otp-btn"
                      type="submit"
                      disabled={submitting || !forgotEmail.trim()}
                      className="h-10 px-5 rounded-xl bg-blue-600 hover:bg-blue-700 text-white font-semibold text-xs sm:text-sm shadow-sm transition-all flex items-center gap-2 cursor-pointer disabled:opacity-50"
                    >
                      {submitting ? (
                        <>
                          <span className="w-4 h-4 border-2 border-white/30 border-t-white rounded-full animate-spin" />
                          <span>Sending...</span>
                        </>
                      ) : (
                        <span>Send Verification Code</span>
                      )}
                    </button>
                  </div>
                </form>
              ) : mode === "forgot_verify" ? (
                /* ────── STEP 2: 6-DIGIT OTP VERIFICATION ────── */
                <form onSubmit={handleVerifyOtpSubmit} noValidate className="space-y-4">
                  <div className="p-3 rounded-xl bg-blue-50/80 border border-blue-200 text-blue-950 text-xs flex items-center justify-between gap-2">
                    <div className="flex items-center gap-2 min-w-0">
                      <KeyRound size={15} className="text-blue-600 shrink-0" />
                      <span className="truncate font-medium">{forgotEmail}</span>
                    </div>
                    <button
                      type="button"
                      onClick={() => switchMode("forgot_email")}
                      className="text-[11px] font-semibold text-blue-700 hover:underline shrink-0 cursor-pointer"
                    >
                      Change
                    </button>
                  </div>

                  <div>
                    <label
                      htmlFor="ag-otp-box-0"
                      className="block text-xs font-semibold text-slate-700 mb-2"
                    >
                      Enter 6-digit code
                    </label>
                    <div className="grid grid-cols-6 gap-2">
                      {otpDigits.map((digit, idx) => (
                        <input
                          key={idx}
                          ref={(el) => {
                            otpInputRefs.current[idx] = el;
                          }}
                          id={`ag-otp-box-${idx}`}
                          type="text"
                          inputMode="numeric"
                          autoComplete={idx === 0 ? "one-time-code" : "off"}
                          maxLength={6}
                          value={digit}
                          onChange={(e) => handleOtpDigitChange(idx, e.target.value)}
                          onKeyDown={(e) => handleOtpKeyDown(idx, e)}
                          onPaste={handleOtpPaste}
                          className="h-12 text-center font-mono text-lg font-bold rounded-xl border border-slate-200 focus:border-blue-500 focus:ring-2 focus:ring-blue-100 text-slate-900 bg-white outline-none transition-all"
                        />
                      ))}
                    </div>
                    <div className="flex items-center justify-between mt-2">
                      <span className="text-[11px] text-slate-400 font-mono">
                        Expires in 10 mins
                      </span>
                      <button
                        type="button"
                        disabled={resendCooldown > 0 || submitting}
                        onClick={() => void handleSendOtp()}
                        className="text-xs font-semibold text-blue-600 hover:text-blue-700 disabled:opacity-40 cursor-pointer"
                      >
                        {resendCooldown > 0 ? `Resend in ${resendCooldown}s` : "Resend code"}
                      </button>
                    </div>
                  </div>

                  {error && (
                    <div
                      className="p-3 rounded-xl bg-rose-50 border border-rose-200 text-rose-800 text-xs font-medium flex items-start gap-2"
                      role="alert"
                    >
                      <AlertTriangle size={14} className="text-rose-600 shrink-0 mt-0.5" />
                      <span className="leading-snug">{error}</span>
                    </div>
                  )}

                  {infoMessage && (
                    <div className="p-3 rounded-xl bg-emerald-50 border border-emerald-200 text-emerald-800 text-xs leading-snug">
                      {infoMessage}
                    </div>
                  )}

                  <div className="flex items-center justify-between gap-3 pt-1">
                    <button
                      type="button"
                      className="inline-flex items-center gap-1.5 text-xs font-semibold text-slate-600 hover:text-slate-900 px-3 py-2 rounded-lg hover:bg-slate-100 transition-colors cursor-pointer"
                      onClick={() => switchMode("login")}
                    >
                      <ArrowLeft size={14} />
                      <span>Back to sign in</span>
                    </button>

                    <button
                      id="ag-verify-otp-btn"
                      type="submit"
                      disabled={submitting || otpCode.length < 6}
                      className="h-10 px-5 rounded-xl bg-blue-600 hover:bg-blue-700 text-white font-semibold text-xs sm:text-sm shadow-sm transition-all flex items-center gap-2 cursor-pointer disabled:opacity-50"
                    >
                      {submitting ? (
                        <>
                          <span className="w-4 h-4 border-2 border-white/30 border-t-white rounded-full animate-spin" />
                          <span>Verifying...</span>
                        </>
                      ) : (
                        <>
                          <span>Verify Code</span>
                          <ArrowRight size={14} />
                        </>
                      )}
                    </button>
                  </div>
                </form>
              ) : mode === "forgot_reset" ? (
                /* ────── STEP 3: SET NEW PASSWORD ────── */
                <form onSubmit={handleCompleteReset} noValidate className="space-y-4">
                  <div>
                    <label
                      htmlFor="ag-new-password"
                      className="block text-xs font-semibold text-slate-700 mb-1.5"
                    >
                      New password
                    </label>
                    <div className="relative">
                      <Lock
                        size={15}
                        className="absolute left-3.5 top-1/2 -translate-y-1/2 text-slate-400 pointer-events-none"
                      />
                      <input
                        id="ag-new-password"
                        type={showNewPassword ? "text" : "password"}
                        value={newPassword}
                        onChange={(e) => {
                          setNewPassword(e.target.value);
                          clearFeedback();
                        }}
                        onKeyDown={handlePasswordKeyState}
                        onKeyUp={handlePasswordKeyState}
                        autoComplete="new-password"
                        placeholder="Create new strong password"
                        autoFocus
                        required
                        className="w-full h-11 pl-10 pr-10 rounded-xl border border-slate-200 focus:border-blue-500 focus:ring-2 focus:ring-blue-100 text-slate-900 text-sm placeholder:text-slate-400 transition-all outline-none"
                      />
                      <button
                        type="button"
                        className="absolute right-3 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-700 transition-colors cursor-pointer"
                        onClick={() => setShowNewPassword((prev) => !prev)}
                        aria-label={showNewPassword ? "Hide password" : "Show password"}
                      >
                        {showNewPassword ? <EyeOff size={17} /> : <Eye size={17} />}
                      </button>
                    </div>
                    {capsLockOn && (
                      <div className="mt-1.5 flex items-center gap-1.5 text-[11px] font-medium text-amber-700">
                        <AlertTriangle size={12} className="shrink-0" />
                        <span>Caps Lock is on</span>
                      </div>
                    )}
                    <PasswordChecklist password={newPassword} />
                  </div>

                  <div>
                    <label
                      htmlFor="ag-confirm-new-password"
                      className="block text-xs font-semibold text-slate-700 mb-1.5"
                    >
                      Confirm new password
                    </label>
                    <div className="relative">
                      <Lock
                        size={15}
                        className="absolute left-3.5 top-1/2 -translate-y-1/2 text-slate-400 pointer-events-none"
                      />
                      <input
                        id="ag-confirm-new-password"
                        type={showConfirmNewPassword ? "text" : "password"}
                        value={confirmNewPassword}
                        onChange={(e) => {
                          setConfirmNewPassword(e.target.value);
                          clearFeedback();
                        }}
                        autoComplete="new-password"
                        placeholder="Confirm new password"
                        required
                        className="w-full h-11 pl-10 pr-10 rounded-xl border border-slate-200 focus:border-blue-500 focus:ring-2 focus:ring-blue-100 text-slate-900 text-sm placeholder:text-slate-400 transition-all outline-none"
                      />
                      <button
                        type="button"
                        className="absolute right-3 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-700 transition-colors cursor-pointer"
                        onClick={() => setShowConfirmNewPassword((prev) => !prev)}
                        aria-label={
                          showConfirmNewPassword ? "Hide confirm password" : "Show confirm password"
                        }
                      >
                        {showConfirmNewPassword ? <EyeOff size={17} /> : <Eye size={17} />}
                      </button>
                    </div>
                    {confirmNewPassword.length > 0 && (
                      <p
                        className={clsx(
                          "mt-1 text-[11px] font-medium",
                          passwordsMatchReset ? "text-emerald-600" : "text-rose-600"
                        )}
                      >
                        {passwordsMatchReset ? "Passwords match" : "Passwords do not match yet"}
                      </p>
                    )}
                  </div>

                  {error && (
                    <div
                      className="p-3 rounded-xl bg-rose-50 border border-rose-200 text-rose-800 text-xs font-medium flex items-start gap-2"
                      role="alert"
                    >
                      <AlertTriangle size={14} className="text-rose-600 shrink-0 mt-0.5" />
                      <span className="leading-snug">{error}</span>
                    </div>
                  )}

                  {infoMessage && (
                    <div className="p-3 rounded-xl bg-emerald-50 border border-emerald-200 text-emerald-800 text-xs leading-snug">
                      {infoMessage}
                    </div>
                  )}

                  <div className="flex items-center justify-between gap-3 pt-1">
                    <button
                      type="button"
                      className="inline-flex items-center gap-1.5 text-xs font-semibold text-slate-600 hover:text-slate-900 px-3 py-2 rounded-lg hover:bg-slate-100 transition-colors cursor-pointer"
                      onClick={() => switchMode("login")}
                    >
                      <ArrowLeft size={14} />
                      <span>Cancel</span>
                    </button>

                    <button
                      id="ag-reset-submit-btn"
                      type="submit"
                      disabled={submitting}
                      className="h-10 px-5 rounded-xl bg-blue-600 hover:bg-blue-700 text-white font-semibold text-xs sm:text-sm shadow-sm transition-all flex items-center gap-2 cursor-pointer disabled:opacity-50"
                    >
                      {submitting ? (
                        <>
                          <span className="w-4 h-4 border-2 border-white/30 border-t-white rounded-full animate-spin" />
                          <span>Updating...</span>
                        </>
                      ) : (
                        <span>Update Password</span>
                      )}
                    </button>
                  </div>
                </form>
              ) : (
                /* ────── STEP 4: RESET SUCCESS ────── */
                <div className="space-y-5 py-4 text-center">
                  <div className="w-12 h-12 rounded-2xl bg-emerald-100 text-emerald-600 flex items-center justify-center mx-auto shadow-sm border border-emerald-200">
                    <CheckCircle2 size={26} />
                  </div>
                  <div className="space-y-1">
                    <h3 className="text-base font-bold text-slate-900">Password updated</h3>
                    <p className="text-xs text-slate-500 leading-relaxed max-w-[320px] mx-auto">
                      Your password for{" "}
                      <strong className="text-slate-900">{forgotEmail}</strong> has been updated.
                      Sign in with your new credentials below.
                    </p>
                  </div>
                  <button
                    id="ag-success-login-btn"
                    type="button"
                    onClick={() => {
                      setUsernameOrEmail(forgotEmail);
                      setPassword("");
                      switchMode("login");
                      setTimeout(() => loginPasswordRef.current?.focus(), 50);
                    }}
                    className="w-full h-11 rounded-xl bg-blue-600 hover:bg-blue-700 text-white font-semibold text-sm shadow-sm transition-all cursor-pointer"
                  >
                    Continue to Sign In
                  </button>
                </div>
              )}
            </div>
          )}
        </div>
      </section>

      {/* Subtle Footer Below Card */}
      <footer className="relative z-10 w-full max-w-[440px] mt-5 px-1 flex items-center justify-center gap-5 text-[11px] text-slate-400">
        <button
          type="button"
          onClick={() =>
            setInfoMessage(
              "Passwords are hashed with PBKDF2-SHA256, OAuth uses CSRF nonces & single-use exchange codes, and each user's scans are strictly isolated."
            )
          }
          className="hover:text-slate-700 cursor-pointer"
        >
          Privacy &amp; Security
        </button>
        <span aria-hidden className="text-slate-300">·</span>
        <button
          type="button"
          onClick={() =>
            setInfoMessage(
              "Need access or locked out? Use Forgot password above or contact your workspace administrator."
            )
          }
          className="hover:text-slate-700 cursor-pointer"
        >
          Help
        </button>
      </footer>
    </main>
  );
}

export default function LoginPage() {
  return (
    <Suspense
      fallback={
        <div className="min-h-screen bg-[#f8fafc] flex items-center justify-center text-xs font-mono text-slate-500">
          Loading authentication workspace...
        </div>
      }
    >
      <LoginPageContent />
    </Suspense>
  );
}
