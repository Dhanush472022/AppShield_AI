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

function PasswordStrengthMeter({ password }: { password: string }) {
  if (!password) return null;
  const strength = evaluatePasswordStrength(password);

  return (
    <div className="mt-2 p-3 rounded-xl bg-slate-50/90 border border-slate-200/90 shadow-xs transition-all duration-200">
      <div className="flex items-center justify-between gap-2 mb-1.5">
        <div className="flex items-center gap-1.5">
          <span className="text-[11px] font-semibold text-slate-700">Password Strength:</span>
          <span className={`text-[11px] font-bold ${strength.textColor}`}>
            {strength.label}
          </span>
        </div>
        <span className="text-[10px] font-mono text-slate-500">
          {strength.score}/5 requirements
        </span>
      </div>

      {/* 5-segment animated indicator */}
      <div className="grid grid-cols-5 gap-1 mb-2.5">
        {[1, 2, 3, 4, 5].map((idx) => {
          const active = strength.score >= idx;
          return (
            <div
              key={idx}
              className={`h-1.5 rounded-full transition-all duration-300 ${
                active ? strength.barColor : "bg-slate-200"
              }`}
            />
          );
        })}
      </div>

      {/* Requirements checklist */}
      <div className="grid grid-cols-2 gap-x-2 gap-y-1 text-[11px]">
        <ChecklistItem met={strength.minLength} label="8+ characters" />
        <ChecklistItem met={strength.hasUpper} label="Uppercase (A-Z)" />
        <ChecklistItem met={strength.hasLower} label="Lowercase (a-z)" />
        <ChecklistItem met={strength.hasNumber} label="Number (0-9)" />
        <ChecklistItem met={strength.hasSpecial} label="Special character (!@#...)" className="col-span-2" />
      </div>
    </div>
  );
}

function ChecklistItem({ met, label, className = "" }: { met: boolean; label: string; className?: string }) {
  return (
    <div
      className={`flex items-center gap-1.5 py-0.5 transition-colors duration-150 ${
        met ? "text-emerald-700 font-medium" : "text-slate-500 font-normal"
      } ${className}`}
    >
      <span
        className={`w-3.5 h-3.5 rounded-full flex items-center justify-center text-[9px] font-bold transition-all duration-200 shrink-0 ${
          met
            ? "bg-emerald-600 text-white shadow-xs"
            : "bg-slate-200 text-slate-400"
        }`}
      >
        {met ? "✓" : "•"}
      </span>
      <span className="truncate">{label}</span>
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
          {/* ── AppShield AI Brand Header ── */}
          <div className="ag-header">
            <div className="ag-logo-wrapper">
              <AppShieldLogo size={44} />
            </div>
            <h1 className="text-xl font-bold tracking-tight text-slate-900 flex items-center gap-1.5 justify-center">
              <span>AppShield</span>
              <span className="text-[10px] font-mono font-semibold bg-blue-50 text-blue-700 px-1.5 py-0.5 rounded border border-blue-200/60">
                AI
              </span>
            </h1>
            <p className="text-[10px] font-mono text-slate-400 uppercase tracking-wider mt-1">{APP_TAGLINE}</p>
          </div>

          {/* ── Section Title ── */}
          <div className="ag-section">
            <h2 className="text-base font-bold text-slate-900 tracking-tight">
              {sectionMeta.title}
            </h2>
            <p className="text-xs text-slate-500 mt-0.5 leading-relaxed font-sans">
              {sectionMeta.subtitle}
            </p>
          </div>

          {/* ── Form Section ── */}
          {mode === "login" || mode === "signup" ? (
            <form className="ag-form" onSubmit={handleSubmit} noValidate>
              {mode === "login" ? (
                /* ────── LOGIN FIELDS ────── */
                <>
                  {/* Username or Email */}
                  <div className="ag-field">
                    <div className="ag-input-wrap">
                      <User className="ag-input-icon" size={18} aria-hidden />
                      <input
                        id="ag-username-or-email"
                        type="text"
                        value={usernameOrEmail}
                        onChange={(e) => setUsernameOrEmail(e.target.value)}
                        autoComplete="username"
                        placeholder="Username or Email"
                        required
                        className="ag-input"
                      />
                    </div>
                  </div>

                  {/* Password */}
                  <div className="ag-field">
                    <div className="ag-input-wrap">
                      <Lock className="ag-input-icon" size={18} aria-hidden />
                      <input
                        id="ag-password"
                        type={showPassword ? "text" : "password"}
                        value={password}
                        onChange={(e) => setPassword(e.target.value)}
                        autoComplete="current-password"
                        placeholder="Password"
                        required
                        className="ag-input ag-input--password"
                      />
                      <button
                        type="button"
                        className="ag-eye-btn"
                        onClick={() => setShowPassword((prev) => !prev)}
                        aria-label={showPassword ? "Hide password" : "Show password"}
                      >
                        {showPassword ? <EyeOff size={16} /> : <Eye size={16} />}
                      </button>
                    </div>
                  </div>

                  {/* Forgot Password Link */}
                  <div className="ag-options-row" style={{ justifyContent: "flex-end" }}>
                    <button
                      type="button"
                      className="ag-link cursor-pointer border-none bg-transparent p-0 text-blue-600 hover:text-blue-700"
                      onClick={handleStartForgotPassword}
                    >
                      Forgot Password?
                    </button>
                  </div>
                </>
              ) : (
                /* ────── SIGNUP FIELDS ────── */
                <>
                  {/* Full Name */}
                  <div className="ag-field">
                    <div className="ag-input-wrap">
                      <User className="ag-input-icon" size={18} aria-hidden />
                      <input
                        id="ag-fullname"
                        type="text"
                        value={fullName}
                        onChange={(e) => setFullName(e.target.value)}
                        autoComplete="name"
                        placeholder="Full Name"
                        required
                        className="ag-input"
                      />
                    </div>
                  </div>

                  {/* Email Address */}
                  <div className="ag-field">
                    <div className="ag-input-wrap">
                      <Mail className="ag-input-icon" size={18} aria-hidden />
                      <input
                        id="ag-signup-email"
                        type="email"
                        value={email}
                        onChange={(e) => setEmail(e.target.value)}
                        autoComplete="email"
                        placeholder="Email Address"
                        required
                        className="ag-input"
                      />
                    </div>
                  </div>

                  {/* Password */}
                  <div className="ag-field">
                    <div className="ag-input-wrap">
                      <Lock className="ag-input-icon" size={18} aria-hidden />
                      <input
                        id="ag-signup-password"
                        type={showPassword ? "text" : "password"}
                        value={password}
                        onChange={(e) => setPassword(e.target.value)}
                        autoComplete="new-password"
                        placeholder="Create Strong Password"
                        required
                        className="ag-input ag-input--password"
                      />
                      <button
                        type="button"
                        className="ag-eye-btn"
                        onClick={() => setShowPassword((prev) => !prev)}
                        aria-label={showPassword ? "Hide password" : "Show password"}
                      >
                        {showPassword ? <EyeOff size={16} /> : <Eye size={16} />}
                      </button>
                    </div>
                    {/* Live Password Strength Meter */}
                    <PasswordStrengthMeter password={password} />
                  </div>

                  {/* Confirm Password */}
                  <div className="ag-field">
                    <div className="ag-input-wrap">
                      <Lock className="ag-input-icon" size={18} aria-hidden />
                      <input
                        id="ag-confirm-password"
                        type={showConfirmPassword ? "text" : "password"}
                        value={confirmPassword}
                        onChange={(e) => setConfirmPassword(e.target.value)}
                        autoComplete="new-password"
                        placeholder="Confirm Password"
                        required
                        className="ag-input ag-input--password"
                      />
                      <button
                        type="button"
                        className="ag-eye-btn"
                        onClick={() => setShowConfirmPassword((prev) => !prev)}
                        aria-label={showConfirmPassword ? "Hide confirm password" : "Show confirm password"}
                      >
                        {showConfirmPassword ? <EyeOff size={16} /> : <Eye size={16} />}
                      </button>
                    </div>
                  </div>
                </>
              )}

              {/* Error Message Display */}
              {error && (
                <div className="ag-error" role="alert">
                  {error}
                </div>
              )}

              {/* Primary Action Button */}
              <button
                id="ag-submit-btn"
                type="submit"
                disabled={submitting}
                className="ag-btn-primary"
              >
                {submitting ? (
                  <>
                    <span className="ag-spinner" aria-hidden />
                    <span>{mode === "login" ? "Logging in..." : "Creating Account..."}</span>
                  </>
                ) : (
                  <span>{mode === "login" ? "Login" : "Create Account"}</span>
                )}
              </button>

              {/* Divider */}
              <div className="ag-divider" aria-hidden>
                <span className="ag-divider-line" />
                <span className="ag-divider-text">OR</span>
                <span className="ag-divider-line" />
              </div>

              {/* Social Login Button */}
              <a href={googleOAuthUrl} className="ag-btn-google">
                <GoogleIcon />
                <span>Continue with Google</span>
              </a>

              {/* Mode Switch Footer */}
              <div className="ag-footer">
                {mode === "login" ? (
                  <>
                    Don't have an account?{" "}
                    <button
                      type="button"
                      className="ag-switch-btn"
                      onClick={() => toggleMode("signup")}
                    >
                      Sign Up
                    </button>
                  </>
                ) : (
                  <>
                    Already have an account?{" "}
                    <button
                      type="button"
                      className="ag-switch-btn"
                      onClick={() => toggleMode("login")}
                    >
                      Login
                    </button>
                  </>
                )}
              </div>
            </form>
          ) : mode === "forgot_email" ? (
            /* ────── FORGOT PASSWORD: STEP 1 (EMAIL) ────── */
            <form className="ag-form" onSubmit={handleSendOtp} noValidate>
              <div className="ag-field">
                <div className="ag-input-wrap">
                  <Mail className="ag-input-icon" size={18} aria-hidden />
                  <input
                    id="ag-forgot-email"
                    type="email"
                    value={forgotEmail}
                    onChange={(e) => setForgotEmail(e.target.value)}
                    autoComplete="email"
                    placeholder="Enter your registered email"
                    required
                    autoFocus
                    className="ag-input"
                  />
                </div>
              </div>

              {error && (
                <div className="ag-error" role="alert">
                  {error}
                </div>
              )}

              <button
                id="ag-send-otp-btn"
                type="submit"
                disabled={submitting || !forgotEmail.trim()}
                className="ag-btn-primary"
              >
                {submitting ? (
                  <>
                    <span className="ag-spinner" aria-hidden />
                    <span>Sending 6-Digit OTP...</span>
                  </>
                ) : (
                  <span>Send Verification OTP</span>
                )}
              </button>

              <div className="ag-footer">
                <button
                  type="button"
                  className="ag-switch-btn flex items-center justify-center gap-1.5 mx-auto"
                  onClick={() => toggleMode("login")}
                >
                  <ArrowLeft size={13} /> Back to Login
                </button>
              </div>
            </form>
          ) : mode === "forgot_otp" ? (
            /* ────── FORGOT PASSWORD: STEP 2 (OTP & NEW PASSWORD) ────── */
            <form className="ag-form" onSubmit={handleResetPasswordWithOtp} noValidate>
              {/* Inbox delivery notice */}
              <div className="p-3 rounded-xl bg-blue-50/80 border border-blue-200/70 text-blue-950 text-xs flex items-start gap-2.5 mb-2 shadow-2xs">
                <Mail size={16} className="text-blue-600 shrink-0 mt-0.5" />
                <div className="leading-snug">
                  <span>A 6-digit verification code has been dispatched to <strong>{forgotEmail}</strong>.</span>
                  <p className="text-[11px] text-blue-700/80 mt-0.5">Please check your email inbox and spam/junk folder.</p>
                </div>
              </div>

              {/* 6-Digit OTP Field */}
              <div className="ag-field">
                <div className="ag-input-wrap">
                  <KeyRound className="ag-input-icon" size={18} aria-hidden />
                  <input
                    id="ag-otp-code"
                    type="text"
                    maxLength={6}
                    value={otpCode}
                    onChange={(e) => setOtpCode(e.target.value.replace(/[^0-9]/g, "").slice(0, 6))}
                    placeholder="Enter 6-digit OTP code"
                    required
                    autoFocus
                    className="ag-input font-mono tracking-widest text-center text-sm font-bold"
                  />
                </div>
              </div>

              {/* New Password */}
              <div className="ag-field">
                <div className="ag-input-wrap">
                  <Lock className="ag-input-icon" size={18} aria-hidden />
                  <input
                    id="ag-new-password"
                    type={showNewPassword ? "text" : "password"}
                    value={newPassword}
                    onChange={(e) => setNewPassword(e.target.value)}
                    placeholder="New Strong Password (min 8 chars)"
                    required
                    className="ag-input ag-input--password"
                  />
                  <button
                    type="button"
                    className="ag-eye-btn"
                    onClick={() => setShowNewPassword((prev) => !prev)}
                    aria-label={showNewPassword ? "Hide password" : "Show password"}
                  >
                    {showNewPassword ? <EyeOff size={16} /> : <Eye size={16} />}
                  </button>
                </div>
                {/* Live Password Strength Meter */}
                <PasswordStrengthMeter password={newPassword} />
              </div>

              {/* Confirm New Password */}
              <div className="ag-field">
                <div className="ag-input-wrap">
                  <Lock className="ag-input-icon" size={18} aria-hidden />
                  <input
                    id="ag-confirm-new-password"
                    type={showConfirmNewPassword ? "text" : "password"}
                    value={confirmNewPassword}
                    onChange={(e) => setConfirmNewPassword(e.target.value)}
                    placeholder="Confirm New Password"
                    required
                    className="ag-input ag-input--password"
                  />
                  <button
                    type="button"
                    className="ag-eye-btn"
                    onClick={() => setShowConfirmNewPassword((prev) => !prev)}
                    aria-label={showConfirmNewPassword ? "Hide confirm password" : "Show confirm password"}
                  >
                    {showConfirmNewPassword ? <EyeOff size={16} /> : <Eye size={16} />}
                  </button>
                </div>
              </div>

              {/* Resend OTP Link */}
              <div className="ag-options-row" style={{ justifyContent: "space-between" }}>
                <span className="text-[10px] text-slate-400 font-mono">Code expires in 10 mins</span>
                <button
                  type="button"
                  disabled={resendCooldown > 0 || submitting}
                  onClick={handleSendOtp}
                  className="ag-link disabled:opacity-40 cursor-pointer text-[11px]"
                >
                  {resendCooldown > 0 ? `Resend in ${resendCooldown}s` : "Resend OTP"}
                </button>
              </div>

              {error && (
                <div className="ag-error" role="alert">
                  {error}
                </div>
              )}
              {infoMessage && (
                <div className="p-2 rounded-lg bg-emerald-50 border border-emerald-200 text-emerald-800 text-[11px] leading-tight">
                  {infoMessage}
                </div>
              )}

              {/* Submit Reset Button */}
              <button
                id="ag-reset-submit-btn"
                type="submit"
                disabled={submitting || otpCode.length < 6 || !evaluatePasswordStrength(newPassword).isStrong}
                className="ag-btn-primary"
              >
                {submitting ? (
                  <>
                    <span className="ag-spinner" aria-hidden />
                    <span>Updating Password...</span>
                  </>
                ) : (
                  <span>Reset Password</span>
                )}
              </button>

              <div className="ag-footer">
                <button
                  type="button"
                  className="ag-switch-btn flex items-center justify-center gap-1.5 mx-auto"
                  onClick={() => toggleMode("login")}
                >
                  <ArrowLeft size={13} /> Back to Login
                </button>
              </div>
            </form>
          ) : (
            /* ────── FORGOT PASSWORD: STEP 3 (SUCCESS) ────── */
            <div className="space-y-4 py-3">
              <div className="w-12 h-12 rounded-full bg-emerald-100 text-emerald-600 flex items-center justify-center mx-auto shadow-sm">
                <CheckCircle2 size={28} />
              </div>
              <div className="text-center space-y-1">
                <h3 className="text-sm font-bold text-slate-900">Security Credentials Updated</h3>
                <p className="text-xs text-slate-500 leading-relaxed font-sans">
                  The password for <strong className="text-slate-800">{forgotEmail}</strong> has been successfully updated. You can now log in with your new password.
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
                className="ag-btn-primary w-full"
              >
                Sign In with New Password
              </button>
            </div>
          )}
        </div>
      </div>
    </main>
  );
}
