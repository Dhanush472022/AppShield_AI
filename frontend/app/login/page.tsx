"use client";

import React, { useEffect, useMemo, useState } from "react";
import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";
import { User, Mail, Lock, Eye, EyeOff, ShieldCheck, KeyRound, ArrowLeft, CheckCircle2, Shield, Check } from "lucide-react";
import { api } from "@/lib/api";
import { APP_NAME, APP_TAGLINE } from "@/lib/messages";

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
  const minLength = (pwd || "").length >= 8;
  const hasUpper = /[A-Z]/.test(pwd || "");
  const hasLower = /[a-z]/.test(pwd || "");
  const hasNumber = /[0-9]/.test(pwd || "");
  const hasSpecial = /[!@#$%^&*()_+\-=\[\]{}|;:,.<>?/~`'\"\\^]/.test(pwd || "");

  const criteria = [minLength, hasUpper, hasLower, hasNumber, hasSpecial];
  const score = criteria.filter(Boolean).length;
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

function PasswordMicroIndicator({ password }: { password: string }) {
  if (!password) return null;
  const strength = evaluatePasswordStrength(password);

  return (
    <div className="mt-1.5 flex items-center justify-between text-[11px]">
      <div className="flex items-center gap-1.5">
        <div className="flex gap-1 items-center">
          {[1, 2, 3, 4].map((i) => {
            const active = strength.score >= (i === 4 ? 5 : i + 1);
            return (
              <span
                key={i}
                className={`h-1 w-4 rounded-full transition-all duration-300 ${
                  active ? strength.barColor : "bg-slate-200"
                }`}
              />
            );
          })}
        </div>
        <span className={`text-[11px] font-semibold ${strength.textColor}`}>
          {strength.label}
        </span>
      </div>
      <span className="text-[10px] text-slate-400">Min 8 chars, mixed case, numbers & symbols</span>
    </div>
  );
}

/* ─── AppShield AI Logo ────────────────────────────────────────── */
function AppShieldLogo({ size = 52 }: { size?: number }) {
  return (
    <div
      style={{ width: size, height: size }}
      className="rounded-2xl bg-gradient-to-br from-blue-600 via-indigo-600 to-blue-700 flex items-center justify-center shadow-lg shadow-blue-500/25"
    >
      <ShieldCheck size={size * 0.58} className="text-white" strokeWidth={2.2} />
    </div>
  );
}

/* ─── Google Icon ─────────────────────────────────────────────── */
function GoogleIcon() {
  return (
    <svg width="18" height="18" viewBox="0 0 48 48" aria-hidden>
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

type AuthMode = "login" | "signup" | "forgot_email" | "forgot_otp" | "forgot_success";

/* ─── Main Component ──────────────────────────────────────────── */
export default function LoginPage() {
  const router = useRouter();
  const searchParams = useSearchParams();
  const nextPath = useMemo(() => searchParams.get("next") || "/dashboard", [searchParams]);

  // Mode: 'login' | 'signup' | 'forgot_email' | 'forgot_otp' | 'forgot_success'
  const [mode, setMode] = useState<AuthMode>("login");

  // Dynamic Form States
  const [fullName, setFullName] = useState("");
  const [usernameOrEmail, setUsernameOrEmail] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");

  // Forgot Password / OTP States
  const [forgotEmail, setForgotEmail] = useState("");
  const [otpCode, setOtpCode] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [confirmNewPassword, setConfirmNewPassword] = useState("");
  const [showNewPassword, setShowNewPassword] = useState(false);
  const [showConfirmNewPassword, setShowConfirmNewPassword] = useState(false);
  const [resetToken, setResetToken] = useState<string | null>(null);
  const [resendCooldown, setResendCooldown] = useState(0);
  const [infoMessage, setInfoMessage] = useState<string | null>(null);

  // UI States
  const [showPassword, setShowPassword] = useState(false);
  const [showConfirmPassword, setShowConfirmPassword] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const googleOAuthUrl = process.env.NEXT_PUBLIC_GOOGLE_OAUTH_URL || "http://localhost:8000/api/auth/google";

  // Google OAuth callback handling
  useEffect(() => {
    const params = new URLSearchParams(window.location.search);
    const token = params.get("token");
    const next = params.get("next") || "/dashboard";
    if (token) {
      window.localStorage.setItem("appshield_admin_token", token);
      if (typeof window !== "undefined") {
        window.sessionStorage.removeItem("appshield_logged_out");
        window.sessionStorage.removeItem("appshield_last_scan");
      }
      window.history.replaceState({}, "", window.location.pathname);
      router.replace(next);
    }
  }, [router]);

  // Cooldown countdown timer for OTP resend
  useEffect(() => {
    if (resendCooldown <= 0) return;
    const timer = setInterval(() => {
      setResendCooldown((prev) => (prev > 0 ? prev - 1 : 0));
    }, 1000);
    return () => clearInterval(timer);
  }, [resendCooldown]);

  // Form Validation & Submission for Login and Signup
  async function handleSubmit(event: React.FormEvent) {
    event.preventDefault();
    setError(null);
    setInfoMessage(null);

    if (mode === "login") {
      if (!usernameOrEmail.trim()) {
        setError("Please enter your Username or Email.");
        return;
      }
      if (!password) {
        setError("Please enter your Password.");
        return;
      }
    } else if (mode === "signup") {
      if (!fullName.trim()) {
        setError("Please enter your Full Name.");
        return;
      }
      if (!email.trim()) {
        setError("Please enter your Email Address.");
        return;
      }
      if (!password) {
        setError("Please enter a Password.");
        return;
      }
      const strength = evaluatePasswordStrength(password);
      if (!strength.isStrong) {
        if (!strength.minLength) {
          setError("Password must be at least 8 characters long.");
        } else if (!strength.hasUpper) {
          setError("Password must contain at least one uppercase letter (A-Z).");
        } else if (!strength.hasLower) {
          setError("Password must contain at least one lowercase letter (a-z).");
        } else if (!strength.hasNumber) {
          setError("Password must contain at least one numeric digit (0-9).");
        } else if (!strength.hasSpecial) {
          setError("Password must contain at least one special character (!@#$%^&* etc.).");
        } else {
          setError("Password must meet all 5 strong password requirements.");
        }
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
        await api.signup(fullName.trim(), email.trim().toLowerCase(), password, true);
      } else {
        await api.loginAdmin(usernameOrEmail.trim(), password, true);
      }
      router.replace(nextPath);
    } catch (submitError: any) {
      if (submitError?.message) {
        setError(submitError.message);
      } else {
        setError("Authentication failed. Please check your credentials.");
      }
      setSubmitting(false);
    }
  }

  // Switch between modes cleanly
  function toggleMode(targetMode: AuthMode) {
    setMode(targetMode);
    setError(null);
    setInfoMessage(null);
    setShowPassword(false);
    setShowConfirmPassword(false);
    setShowNewPassword(false);
    setShowConfirmNewPassword(false);
  }

  // Start Forgot Password Flow
  function handleStartForgotPassword() {
    setError(null);
    setInfoMessage(null);
    setOtpCode("");
    setNewPassword("");
    setConfirmNewPassword("");
    if (usernameOrEmail.includes("@")) {
      setForgotEmail(usernameOrEmail.trim());
    }
    setMode("forgot_email");
  }

  // Request 6-digit OTP code to email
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
      setInfoMessage(res?.message || `A 6-digit verification code has been dispatched to ${clean}.`);
      setMode("forgot_otp");
      setResendCooldown(60);
    } catch (err: any) {
      setError(err?.message || "Failed to send reset code. Please check your email and try again.");
    } finally {
      setSubmitting(false);
    }
  }

  // Verify OTP and update new password
  async function handleResetPasswordWithOtp(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setInfoMessage(null);

    const cleanOtp = otpCode.trim().replace(/\s+/g, "");
    if (!cleanOtp || cleanOtp.length < 6) {
      setError("Please enter the complete 6-digit verification OTP.");
      return;
    }
    if (!newPassword) {
      setError("Please enter a new password.");
      return;
    }
    const strength = evaluatePasswordStrength(newPassword);
    if (!strength.isStrong) {
      if (!strength.minLength) {
        setError("New password must be at least 8 characters long.");
      } else if (!strength.hasUpper) {
        setError("New password must contain at least one uppercase letter (A-Z).");
      } else if (!strength.hasLower) {
        setError("New password must contain at least one lowercase letter (a-z).");
      } else if (!strength.hasNumber) {
        setError("New password must contain at least one numeric digit (0-9).");
      } else if (!strength.hasSpecial) {
        setError("New password must contain at least one special character (!@#$%^&* etc.).");
      } else {
        setError("New password must meet all 5 strong password requirements.");
      }
      return;
    }
    if (newPassword !== confirmNewPassword) {
      setError("Passwords do not match.");
      return;
    }

    setSubmitting(true);
    try {
      const res = await api.forgotPasswordReset({
        email: forgotEmail.trim().toLowerCase(),
        otp: cleanOtp,
        new_password: newPassword,
        reset_token: resetToken || undefined,
      });
      setInfoMessage(res?.message || "Password successfully reset!");
      setMode("forgot_success");
    } catch (err: any) {
      setError(err?.message || "Password reset failed. Please verify your OTP code and try again.");
    } finally {
      setSubmitting(false);
    }
  }

  // Dynamic titles and subtitles
  const sectionMeta = useMemo(() => {
    switch (mode) {
      case "signup":
        return {
          title: "Create Security Account",
          subtitle: "Register credentials to audit Android packages",
        };
      case "forgot_email":
        return {
          title: "Reset Password",
          subtitle: "Enter your registered email to receive a 6-digit OTP code",
        };
      case "forgot_otp":
        return {
          title: "Verify OTP & Reset",
          subtitle: `Enter the 6-digit code sent to ${forgotEmail || "your email"}`,
        };
      case "forgot_success":
        return {
          title: "Password Updated",
          subtitle: "Your credentials have been securely updated in the database",
        };
      case "login":
      default:
        return {
          title: "Welcome Back",
          subtitle: "Sign in to access your forensic threat dossiers",
        };
    }
  }, [mode, forgotEmail]);

  return (
    <main className="ag-page">
      <div className="ag-layout">
        <div className="ag-card">
          {/* ── Top Header / Google Style ── */}
          <div>
            {/* Logo lockup */}
            <div className="flex items-center justify-between mb-4">
              <div className="flex items-center gap-2.5">
                <div className="w-10 h-10 rounded-xl bg-gradient-to-br from-blue-600 to-indigo-600 flex items-center justify-center text-white shadow-xs">
                  <ShieldCheck size={22} strokeWidth={2.4} />
                </div>
                <div>
                  <div className="flex items-center gap-1.5">
                    <span className="font-semibold text-lg text-[#1f1f1f] tracking-tight">AppShield</span>
                    <span className="text-[10px] font-mono font-bold bg-blue-50 text-blue-700 px-1.5 py-0.5 rounded border border-blue-200/60">
                      AI
                    </span>
                  </div>
                </div>
              </div>
              <div className="flex items-center gap-1.5 text-[11px] font-medium text-emerald-800 bg-emerald-50 px-2.5 py-1 rounded-full border border-emerald-200/70">
                <span className="w-1.5 h-1.5 rounded-full bg-emerald-500 animate-pulse" />
                <span>SOC Active</span>
              </div>
            </div>

            {/* Google-style Heading */}
            <div className="mt-5 mb-5">
              <h1 className="text-2xl font-normal text-[#1f1f1f] tracking-tight">
                {mode === "login"
                  ? "Sign in"
                  : mode === "signup"
                  ? "Create an account"
                  : mode === "forgot_email"
                  ? "Account recovery"
                  : mode === "forgot_otp"
                  ? "2-Step Verification"
                  : "Password updated"}
              </h1>
              <p className="text-sm text-[#444746] mt-1 font-normal">
                {mode === "login"
                  ? "to continue to AppShield Security"
                  : mode === "signup"
                  ? "to start auditing Android applications"
                  : mode === "forgot_email"
                  ? "Enter your verified account email to recover access"
                  : mode === "forgot_otp"
                  ? `Enter the 6-digit verification code sent to ${forgotEmail}`
                  : "Your password has been changed successfully"}
              </p>
            </div>
          </div>

          {/* ── Form Section ── */}
          <div className="my-auto py-1">
            {mode === "login" || mode === "signup" ? (
              <form onSubmit={handleSubmit} noValidate className="space-y-4">
                {/* Google OAuth Continue */}
                <a
                  href={googleOAuthUrl}
                  className="w-full h-11 rounded-full border border-[#747775]/35 hover:bg-[#f8fafd] hover:border-[#1f1f1f]/50 text-[#1f1f1f] text-sm font-medium flex items-center justify-center gap-3 transition-colors shadow-2xs"
                >
                  <GoogleIcon />
                  <span>Sign in with Google</span>
                </a>

                {/* Divider */}
                <div className="relative flex items-center my-4">
                  <div className="w-full border-t border-[#e0e2ec]" />
                  <span className="absolute left-1/2 -translate-x-1/2 bg-white px-3 text-xs text-[#747775]">
                    or
                  </span>
                </div>

                {mode === "login" ? (
                  /* ────── LOGIN FIELDS (GOOGLE STYLE) ────── */
                  <div className="space-y-4">
                    <div>
                      <label htmlFor="ag-username-or-email" className="block text-xs font-medium text-[#444746] mb-1.5">
                        Email or username
                      </label>
                      <input
                        id="ag-username-or-email"
                        type="text"
                        value={usernameOrEmail}
                        onChange={(e) => setUsernameOrEmail(e.target.value)}
                        autoComplete="username"
                        placeholder="Enter email or username"
                        required
                        className="w-full h-12 px-4 rounded-lg border border-[#747775]/40 focus:border-[#0b57d0] focus:ring-1 focus:ring-[#0b57d0] text-[#1f1f1f] text-sm placeholder:text-[#747775] transition-all outline-none"
                      />
                    </div>

                    <div>
                      <div className="flex items-center justify-between mb-1.5">
                        <label htmlFor="ag-password" className="text-xs font-medium text-[#444746]">
                          Password
                        </label>
                        <button
                          type="button"
                          className="text-xs font-medium text-[#0b57d0] hover:text-[#0842a0] hover:underline"
                          onClick={handleStartForgotPassword}
                        >
                          Forgot password?
                        </button>
                      </div>
                      <div className="relative">
                        <input
                          id="ag-password"
                          type={showPassword ? "text" : "password"}
                          value={password}
                          onChange={(e) => setPassword(e.target.value)}
                          autoComplete="current-password"
                          placeholder="Enter your password"
                          required
                          className="w-full h-12 px-4 pr-11 rounded-lg border border-[#747775]/40 focus:border-[#0b57d0] focus:ring-1 focus:ring-[#0b57d0] text-[#1f1f1f] text-sm placeholder:text-[#747775] transition-all outline-none"
                        />
                        <button
                          type="button"
                          className="absolute right-3.5 top-1/2 -translate-y-1/2 text-[#747775] hover:text-[#1f1f1f] transition-colors"
                          onClick={() => setShowPassword((prev) => !prev)}
                          aria-label={showPassword ? "Hide password" : "Show password"}
                        >
                          {showPassword ? <EyeOff size={18} /> : <Eye size={18} />}
                        </button>
                      </div>
                    </div>
                  </div>
                ) : (
                  /* ────── SIGNUP FIELDS (GOOGLE STYLE) ────── */
                  <div className="space-y-3.5">
                    <div>
                      <label htmlFor="ag-fullname" className="block text-xs font-medium text-[#444746] mb-1.5">
                        Full name
                      </label>
                      <input
                        id="ag-fullname"
                        type="text"
                        value={fullName}
                        onChange={(e) => setFullName(e.target.value)}
                        autoComplete="name"
                        placeholder="Your full name"
                        required
                        className="w-full h-12 px-4 rounded-lg border border-[#747775]/40 focus:border-[#0b57d0] focus:ring-1 focus:ring-[#0b57d0] text-[#1f1f1f] text-sm placeholder:text-[#747775] transition-all outline-none"
                      />
                    </div>

                    <div>
                      <label htmlFor="ag-signup-email" className="block text-xs font-medium text-[#444746] mb-1.5">
                        Email address
                      </label>
                      <input
                        id="ag-signup-email"
                        type="email"
                        value={email}
                        onChange={(e) => setEmail(e.target.value)}
                        autoComplete="email"
                        placeholder="name@example.com"
                        required
                        className="w-full h-12 px-4 rounded-lg border border-[#747775]/40 focus:border-[#0b57d0] focus:ring-1 focus:ring-[#0b57d0] text-[#1f1f1f] text-sm placeholder:text-[#747775] transition-all outline-none"
                      />
                    </div>

                    <div>
                      <label htmlFor="ag-signup-password" className="block text-xs font-medium text-[#444746] mb-1.5">
                        Password
                      </label>
                      <div className="relative">
                        <input
                          id="ag-signup-password"
                          type={showPassword ? "text" : "password"}
                          value={password}
                          onChange={(e) => setPassword(e.target.value)}
                          autoComplete="new-password"
                          placeholder="Create a password"
                          required
                          className="w-full h-12 px-4 pr-11 rounded-lg border border-[#747775]/40 focus:border-[#0b57d0] focus:ring-1 focus:ring-[#0b57d0] text-[#1f1f1f] text-sm placeholder:text-[#747775] transition-all outline-none"
                        />
                        <button
                          type="button"
                          className="absolute right-3.5 top-1/2 -translate-y-1/2 text-[#747775] hover:text-[#1f1f1f] transition-colors"
                          onClick={() => setShowPassword((prev) => !prev)}
                          aria-label={showPassword ? "Hide password" : "Show password"}
                        >
                          {showPassword ? <EyeOff size={18} /> : <Eye size={18} />}
                        </button>
                      </div>
                      <p className="text-[11px] text-[#444746] mt-1.5">
                        Use 8 or more characters with a mix of letters, numbers & symbols
                      </p>
                      <PasswordMicroIndicator password={password} />
                    </div>

                    <div>
                      <label htmlFor="ag-confirm-password" className="block text-xs font-medium text-[#444746] mb-1.5">
                        Confirm password
                      </label>
                      <div className="relative">
                        <input
                          id="ag-confirm-password"
                          type={showConfirmPassword ? "text" : "password"}
                          value={confirmPassword}
                          onChange={(e) => setConfirmPassword(e.target.value)}
                          autoComplete="new-password"
                          placeholder="Confirm your password"
                          required
                          className="w-full h-12 px-4 pr-11 rounded-lg border border-[#747775]/40 focus:border-[#0b57d0] focus:ring-1 focus:ring-[#0b57d0] text-[#1f1f1f] text-sm placeholder:text-[#747775] transition-all outline-none"
                        />
                        <button
                          type="button"
                          className="absolute right-3.5 top-1/2 -translate-y-1/2 text-[#747775] hover:text-[#1f1f1f] transition-colors"
                          onClick={() => setShowConfirmPassword((prev) => !prev)}
                          aria-label={showConfirmPassword ? "Hide confirm password" : "Show confirm password"}
                        >
                          {showConfirmPassword ? <EyeOff size={18} /> : <Eye size={18} />}
                        </button>
                      </div>
                    </div>
                  </div>
                )}

                {/* Error Banner */}
                {error && (
                  <div className="p-3 rounded-lg bg-rose-50 border border-rose-200/80 text-rose-800 text-xs font-medium flex items-start gap-2" role="alert">
                    <div className="w-1.5 h-1.5 rounded-full bg-rose-500 shrink-0 mt-1.5" />
                    <span className="leading-snug">{error}</span>
                  </div>
                )}

                {/* ── Google Signature Bottom Action Row ── */}
                <div className="flex items-center justify-between pt-4">
                  {mode === "login" ? (
                    <button
                      type="button"
                      onClick={() => toggleMode("signup")}
                      className="text-sm font-semibold text-[#0b57d0] hover:bg-[#e8f0fe] px-4 py-2.5 rounded-full transition-colors cursor-pointer"
                    >
                      Create account
                    </button>
                  ) : (
                    <button
                      type="button"
                      onClick={() => toggleMode("login")}
                      className="text-sm font-semibold text-[#0b57d0] hover:bg-[#e8f0fe] px-4 py-2.5 rounded-full transition-colors cursor-pointer"
                    >
                      Sign in instead
                    </button>
                  )}

                  <button
                    id="ag-submit-btn"
                    type="submit"
                    disabled={submitting}
                    className="h-10 px-7 rounded-full bg-[#0b57d0] hover:bg-[#0842a0] text-white font-medium text-sm shadow-xs transition-colors flex items-center gap-2 cursor-pointer disabled:opacity-60"
                  >
                    {submitting ? (
                      <>
                        <span className="w-4 h-4 border-2 border-white/30 border-t-white rounded-full animate-spin" />
                        <span>{mode === "login" ? "Signing in..." : "Creating..."}</span>
                      </>
                    ) : (
                      <span>{mode === "login" ? "Sign in" : "Next"}</span>
                    )}
                  </button>
                </div>
              </form>
            ) : mode === "forgot_email" ? (
              /* ────── FORGOT PASSWORD: STEP 1 (EMAIL) ────── */
              <form onSubmit={handleSendOtp} noValidate className="space-y-4">
                <div>
                  <label htmlFor="ag-forgot-email" className="block text-xs font-medium text-[#444746] mb-1.5">
                    Account email
                  </label>
                  <input
                    id="ag-forgot-email"
                    type="email"
                    value={forgotEmail}
                    onChange={(e) => setForgotEmail(e.target.value)}
                    autoComplete="email"
                    placeholder="Enter your registered email"
                    required
                    autoFocus
                    className="w-full h-12 px-4 rounded-lg border border-[#747775]/40 focus:border-[#0b57d0] focus:ring-1 focus:ring-[#0b57d0] text-[#1f1f1f] text-sm placeholder:text-[#747775] transition-all outline-none"
                  />
                </div>

                {error && (
                  <div className="p-3 rounded-lg bg-rose-50 border border-rose-200/80 text-rose-800 text-xs font-medium flex items-start gap-2" role="alert">
                    <div className="w-1.5 h-1.5 rounded-full bg-rose-500 shrink-0 mt-1.5" />
                    <span className="leading-snug">{error}</span>
                  </div>
                )}

                <div className="flex items-center justify-between pt-4">
                  <button
                    type="button"
                    className="text-sm font-semibold text-[#0b57d0] hover:bg-[#e8f0fe] px-4 py-2.5 rounded-full transition-colors cursor-pointer"
                    onClick={() => toggleMode("login")}
                  >
                    Back to sign in
                  </button>

                  <button
                    id="ag-send-otp-btn"
                    type="submit"
                    disabled={submitting || !forgotEmail.trim()}
                    className="h-10 px-7 rounded-full bg-[#0b57d0] hover:bg-[#0842a0] text-white font-medium text-sm shadow-xs transition-colors flex items-center gap-2 cursor-pointer disabled:opacity-60"
                  >
                    {submitting ? (
                      <>
                        <span className="w-4 h-4 border-2 border-white/30 border-t-white rounded-full animate-spin" />
                        <span>Sending code...</span>
                      </>
                    ) : (
                      <span>Send code</span>
                    )}
                  </button>
                </div>
              </form>
            ) : mode === "forgot_otp" ? (
              /* ────── FORGOT PASSWORD: STEP 2 (OTP & NEW PASSWORD) ────── */
              <form onSubmit={handleResetPasswordWithOtp} noValidate className="space-y-4">
                <div className="p-3 rounded-lg bg-blue-50/70 border border-blue-200/60 text-blue-950 text-xs flex items-start gap-2.5">
                  <Mail size={16} className="text-[#0b57d0] shrink-0 mt-0.5" />
                  <div className="leading-snug">
                    <span>A 6-digit code was sent to <strong>{forgotEmail}</strong>.</span>
                    <p className="text-[11px] text-blue-700/80 mt-0.5">Please check your inbox or spam folder.</p>
                  </div>
                </div>

                <div>
                  <label htmlFor="ag-otp-code" className="block text-xs font-medium text-[#444746] mb-1.5">
                    6-Digit verification code
                  </label>
                  <input
                    id="ag-otp-code"
                    type="text"
                    maxLength={6}
                    value={otpCode}
                    onChange={(e) => setOtpCode(e.target.value.replace(/[^0-9]/g, "").slice(0, 6))}
                    placeholder="000000"
                    required
                    autoFocus
                    className="w-full h-12 px-4 rounded-lg border border-[#747775]/40 focus:border-[#0b57d0] focus:ring-1 focus:ring-[#0b57d0] text-center font-mono tracking-widest text-lg font-bold text-[#1f1f1f] placeholder:text-[#747775] transition-all outline-none"
                  />
                </div>

                <div>
                  <label htmlFor="ag-new-password" className="block text-xs font-medium text-[#444746] mb-1.5">
                    New password
                  </label>
                  <div className="relative">
                    <input
                      id="ag-new-password"
                      type={showNewPassword ? "text" : "password"}
                      value={newPassword}
                      onChange={(e) => setNewPassword(e.target.value)}
                      placeholder="Enter new password"
                      required
                      className="w-full h-12 px-4 pr-11 rounded-lg border border-[#747775]/40 focus:border-[#0b57d0] focus:ring-1 focus:ring-[#0b57d0] text-[#1f1f1f] text-sm placeholder:text-[#747775] transition-all outline-none"
                    />
                    <button
                      type="button"
                      className="absolute right-3.5 top-1/2 -translate-y-1/2 text-[#747775] hover:text-[#1f1f1f] transition-colors"
                      onClick={() => setShowNewPassword((prev) => !prev)}
                      aria-label={showNewPassword ? "Hide password" : "Show password"}
                    >
                      {showNewPassword ? <EyeOff size={18} /> : <Eye size={18} />}
                    </button>
                  </div>
                  <PasswordMicroIndicator password={newPassword} />
                </div>

                <div>
                  <label htmlFor="ag-confirm-new-password" className="block text-xs font-medium text-[#444746] mb-1.5">
                    Confirm new password
                  </label>
                  <div className="relative">
                    <input
                      id="ag-confirm-new-password"
                      type={showConfirmNewPassword ? "text" : "password"}
                      value={confirmNewPassword}
                      onChange={(e) => setConfirmNewPassword(e.target.value)}
                      placeholder="Confirm new password"
                      required
                      className="w-full h-12 px-4 pr-11 rounded-lg border border-[#747775]/40 focus:border-[#0b57d0] focus:ring-1 focus:ring-[#0b57d0] text-[#1f1f1f] text-sm placeholder:text-[#747775] transition-all outline-none"
                    />
                    <button
                      type="button"
                      className="absolute right-3.5 top-1/2 -translate-y-1/2 text-[#747775] hover:text-[#1f1f1f] transition-colors"
                      onClick={() => setShowConfirmNewPassword((prev) => !prev)}
                      aria-label={showConfirmNewPassword ? "Hide confirm password" : "Show confirm password"}
                    >
                      {showConfirmNewPassword ? <EyeOff size={18} /> : <Eye size={18} />}
                    </button>
                  </div>
                </div>

                <div className="flex items-center justify-between text-xs pt-0.5">
                  <span className="text-[11px] text-[#747775] font-mono">Code expires in 10 mins</span>
                  <button
                    type="button"
                    disabled={resendCooldown > 0 || submitting}
                    onClick={handleSendOtp}
                    className="text-xs font-medium text-[#0b57d0] hover:text-[#0842a0] disabled:opacity-40 cursor-pointer"
                  >
                    {resendCooldown > 0 ? `Resend in ${resendCooldown}s` : "Resend code"}
                  </button>
                </div>

                {error && (
                  <div className="p-3 rounded-lg bg-rose-50 border border-rose-200/80 text-rose-800 text-xs font-medium flex items-start gap-2" role="alert">
                    <div className="w-1.5 h-1.5 rounded-full bg-rose-500 shrink-0 mt-1.5" />
                    <span className="leading-snug">{error}</span>
                  </div>
                )}
                {infoMessage && (
                  <div className="p-3 rounded-lg bg-emerald-50 border border-emerald-200 text-emerald-800 text-xs leading-tight">
                    {infoMessage}
                  </div>
                )}

                <div className="flex items-center justify-between pt-4">
                  <button
                    type="button"
                    className="text-sm font-semibold text-[#0b57d0] hover:bg-[#e8f0fe] px-4 py-2.5 rounded-full transition-colors cursor-pointer"
                    onClick={() => toggleMode("login")}
                  >
                    Back to sign in
                  </button>

                  <button
                    id="ag-reset-submit-btn"
                    type="submit"
                    disabled={submitting || otpCode.length < 6 || !evaluatePasswordStrength(newPassword).isStrong}
                    className="h-10 px-7 rounded-full bg-[#0b57d0] hover:bg-[#0842a0] text-white font-medium text-sm shadow-xs transition-colors flex items-center gap-2 cursor-pointer disabled:opacity-60"
                  >
                    {submitting ? (
                      <>
                        <span className="w-4 h-4 border-2 border-white/30 border-t-white rounded-full animate-spin" />
                        <span>Updating...</span>
                      </>
                    ) : (
                      <span>Reset password</span>
                    )}
                  </button>
                </div>
              </form>
            ) : (
              /* ────── FORGOT PASSWORD: STEP 3 (SUCCESS) ────── */
              <div className="space-y-4 py-4 text-center">
                <div className="w-12 h-12 rounded-full bg-emerald-100 text-emerald-600 flex items-center justify-center mx-auto shadow-xs">
                  <CheckCircle2 size={26} />
                </div>
                <div className="space-y-1">
                  <h3 className="text-base font-medium text-[#1f1f1f]">Password changed</h3>
                  <p className="text-xs text-[#444746] leading-relaxed max-w-[320px] mx-auto">
                    Your password for <strong className="text-[#1f1f1f]">{forgotEmail}</strong> has been updated. You can now sign in with your new password.
                  </p>
                </div>
                <button
                  id="ag-success-login-btn"
                  type="button"
                  onClick={() => {
                    setUsernameOrEmail(forgotEmail);
                    setPassword("");
                    toggleMode("login");
                  }}
                  className="h-10 px-7 rounded-full bg-[#0b57d0] hover:bg-[#0842a0] text-white font-medium text-sm shadow-xs transition-colors cursor-pointer"
                >
                  Continue to sign in
                </button>
              </div>
            )}
          </div>

          {/* ── Google-style Bottom Language / Legal Footer ── */}
          <div className="pt-4 border-t border-[#e0e2ec] flex items-center justify-between text-xs text-[#747775]">
            <div className="hover:text-[#1f1f1f] cursor-pointer">
              <span>English (United States)</span>
            </div>
            <div className="flex items-center gap-5">
              <span className="hover:text-[#1f1f1f] cursor-pointer">Help</span>
              <span className="hover:text-[#1f1f1f] cursor-pointer">Privacy</span>
              <span className="hover:text-[#1f1f1f] cursor-pointer">Terms</span>
            </div>
          </div>
        </div>
      </div>
    </main>
  );
}
