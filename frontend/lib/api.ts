/**
 * Thin API client for the FastAPI backend.
 * Set NEXT_PUBLIC_API_URL in .env.local (defaults to localhost:8000).
 */
import { ScanResult } from "./types";

const API_BASE = process.env.NEXT_PUBLIC_API_URL || "http://localhost:8000";
const ADMIN_TOKEN_KEY = "appshield_admin_token";

function getAdminToken() {
  if (typeof window === "undefined") return null;
  return (
    window.localStorage.getItem(ADMIN_TOKEN_KEY) ||
    window.sessionStorage.getItem(ADMIN_TOKEN_KEY)
  );
}

function getAdminPayload() {
  const token = getAdminToken();
  if (!token) return null;
  const parts = token.split(".");
  if (parts.length < 2) return null;
  try {
    const payloadBase64 = parts[1].replace(/-/g, "+").replace(/_/g, "/");
    const padded = payloadBase64 + "=".repeat((4 - (payloadBase64.length % 4)) % 4);
    const json = atob(padded);
    return JSON.parse(json);
  } catch {
    return null;
  }
}

function getAdminUsername() {
  const payload = getAdminPayload();
  if (typeof payload?.username === "string" && payload.username) return payload.username;
  if (typeof payload?.sub === "string" && payload.sub) return payload.sub.split("@")[0];
  return "";
}

function getAdminEmail() {
  const payload = getAdminPayload();
  if (payload) {
    if (typeof payload.email === "string" && payload.email) return payload.email;
    if (typeof payload.sub === "string" && payload.sub.includes("@")) return payload.sub;
    if (typeof payload.sub === "string" && payload.sub) return `${payload.sub}@appshield.ai`;
  }
  return "";
}

function getAdminFullName() {
  const payload = getAdminPayload();
  if (payload?.full_name) return payload.full_name;
  if (payload?.username) return payload.username;
  const email = getAdminEmail();
  if (email && email !== "admin@appshield.ai") {
    const userPart = email.split("@")[0];
    return userPart.charAt(0).toUpperCase() + userPart.slice(1);
  }
  return payload ? "User" : "";
}

export function getEmailInitials(email?: string | null, name?: string | null): string {
  const cleanEmail = (email || "").trim().toLowerCase();
  const cleanName = (name || "").trim();

  // If email is explicitly admin or starts with admin@
  if (cleanEmail === "admin" || cleanEmail.startsWith("admin@")) {
    return "SA";
  }

  // If full name is provided with 2+ words (e.g. "Security Analyst" -> SA)
  if (cleanName && !cleanName.includes("@") && cleanName.toLowerCase() !== "system administrator") {
    const nameParts = cleanName.split(/\s+/).filter(Boolean);
    if (nameParts.length >= 2) {
      return (nameParts[0][0] + nameParts[1][0]).toUpperCase();
    }
  }

  if (cleanEmail) {
    const localPart = cleanEmail.split("@")[0] || "";
    const lettersOnly = localPart.replace(/[^a-z]/g, "");

    // Check if initials pattern matches
    if (lettersOnly.includes("bs") && lettersOnly.length > 2) {
      return (lettersOnly[0] + "b").toUpperCase();
    }

    // Check if separated by dots, dashes, underscores (e.g. john.doe -> JD)
    const separatedParts = localPart.split(/[\._\-+]/).filter(Boolean);
    if (separatedParts.length >= 2) {
      const p1 = separatedParts[0].replace(/[^a-z]/g, "");
      const p2 = separatedParts[1].replace(/[^a-z]/g, "");
      if (p1 && p2) {
        return (p1[0] + p2[0]).toUpperCase();
      }
    }

    if (lettersOnly.length >= 2) {
      return lettersOnly.slice(0, 2).toUpperCase();
    }
    if (localPart.length >= 2) {
      return localPart.slice(0, 2).toUpperCase();
    }
  }

  if (cleanName && !cleanName.includes("@")) {
    const nameParts = cleanName.split(/\s+/).filter(Boolean);
    if (nameParts.length >= 2) {
      return (nameParts[0][0] + nameParts[1][0]).toUpperCase();
    }
    return cleanName.slice(0, 2).toUpperCase();
  }

  return "SA";
}

function getAdminRole() {
  const payload = getAdminPayload();
  if (!payload) return "User";
  const email = (payload.email || payload.sub || "").toLowerCase();
  if (email.startsWith("admin@") || email === "admin" || payload.role === "admin" || payload.role === "super_admin" || payload.sub === "admin") {
    return "Administrator";
  }
  return "User";
}

export function getCurrentScopedEmail(): string {
  if (typeof window === "undefined") return "guest@appshield.ai";
  const email = (getAdminEmail() || "").trim().toLowerCase();
  return email || "guest@appshield.ai";
}

/**
 * Determines if an application dossier represents a genuine Google Play Store app that can be re-scanned.
 * Sideloaded / unofficial APKs (uploads, direct APK links, unverified mods) are purged from the secure
 * sandbox after scanning for security, so re-scanning is exclusively reserved for Google Play Store apps.
 */
export function isRescannablePlayStoreApp(scan?: ScanResult | null): boolean {
  if (!scan) return false;
  const inputType = (scan.input_type || "").toLowerCase();
  // Uploaded APK binaries and direct download link APKs are purged from sandbox after scanning
  if (inputType === "apk_upload" || inputType === "apk_url") {
    return false;
  }
  const appNameLower = (scan.app_name || "").toLowerCase();
  const pkgLower = (scan.package_name || "").toLowerCase();
  const isWhatsAppClone = (appNameLower.includes("whatsapp") || pkgLower.includes("whatsapp")) && pkgLower !== "com.whatsapp";
  const isKnownMod =
    isWhatsAppClone ||
    ["gbwhatsapp", "yowhatsapp", "fmwhatsapp", "whatsappplus", "aerowhatsapp", "ogwhatsapp", "mod", "hack", "cracked", "instander", "revanced", "lucky.patcher"].some(
      (term) => pkgLower.includes(term) || appNameLower.includes(term)
    );
  if (isKnownMod || scan.critical_override) {
    return false;
  }
  const categoryLower = (scan.category || "").toLowerCase();
  if (categoryLower.includes("sideload") || categoryLower.includes("unofficial") || categoryLower.includes("off-store")) {
    return false;
  }
  if (scan.metadata?.is_sideload || scan.metadata?.is_mod) {
    return false;
  }
  return inputType === "play_url" || inputType === "package_name";
}

export function getUserStorageKey(userEmail?: string): string {
  const email = (userEmail || getCurrentScopedEmail()).trim().toLowerCase();
  return `appshield_scans_${email || "guest"}`;
}

export function getStoredScans(targetUserEmail?: string): ScanResult[] {
  if (typeof window === "undefined") return [];
  const scansMap = new Map<string, ScanResult>();
  const activeEmail = (targetUserEmail || getCurrentScopedEmail()).trim().toLowerCase();
  const isAdmin = getAdminRole() === "Administrator";
  const isAllScope = targetUserEmail === "all" && isAdmin;

  if (isAllScope) {
    // Admin viewing all organization records
    try {
      for (let i = 0; i < window.localStorage.length; i++) {
        const k = window.localStorage.key(i);
        if (k && (k.startsWith("appshield_scans_") || k === "appshield_scans_history")) {
          const raw = window.localStorage.getItem(k);
          if (raw) {
            const parsed = JSON.parse(raw);
            if (Array.isArray(parsed)) {
              for (const item of parsed) {
                if (item && item.scan_id) {
                  scansMap.set(item.scan_id, item);
                }
              }
            }
          }
        }
      }
    } catch {}
  } else {
    // Strictly load ONLY this user's storage bucket
    const key = getUserStorageKey(activeEmail);
    try {
      const raw = window.localStorage.getItem(key);
      if (raw) {
        const parsed = JSON.parse(raw);
        if (Array.isArray(parsed)) {
          for (const item of parsed) {
            if (item && item.scan_id) {
              const scanOwner = (item.user_email || item.scanned_by || "").trim().toLowerCase();
              if (!scanOwner || scanOwner === activeEmail || (!activeEmail && scanOwner.includes("guest")) || (activeEmail.includes("guest") && scanOwner.includes("guest"))) {
                scansMap.set(item.scan_id, item);
              }
            }
          }
        }
      }
    } catch {}

    // Check user-scoped and global session cache
    try {
      const sessionKeys = [`appshield_last_scan_${activeEmail}`, "appshield_last_scan"];
      for (const sk of sessionKeys) {
        const raw = window.sessionStorage.getItem(sk);
        if (raw) {
          const parsed = JSON.parse(raw);
          if (parsed && parsed.scan_id && !scansMap.has(parsed.scan_id)) {
            scansMap.set(parsed.scan_id, parsed);
          }
        }
      }
    } catch {}

    // Fallback: if user bucket is empty, inspect legacy history key
    if (scansMap.size === 0) {
      try {
        const rawHistory = window.localStorage.getItem("appshield_scans_history");
        if (rawHistory) {
          const parsed = JSON.parse(rawHistory);
          if (Array.isArray(parsed)) {
            for (const item of parsed) {
              if (item && item.scan_id) {
                scansMap.set(item.scan_id, item);
              }
            }
          }
        }
      } catch {}
    }
  }

  const allScans = Array.from(scansMap.values());
  allScans.sort((a, b) => {
    const ta = a.scanned_at ? new Date(a.scanned_at).getTime() : 0;
    const tb = b.scanned_at ? new Date(b.scanned_at).getTime() : 0;
    return tb - ta;
  });

  return allScans;
}

export function persistScanResult(scan: ScanResult, explicitEmail?: string) {
  if (typeof window === "undefined" || !scan || !scan.scan_id) return;
  const owner = (explicitEmail || scan.user_email || scan.scanned_by || getCurrentScopedEmail()).trim().toLowerCase();
  scan.user_email = owner;
  scan.scanned_by = owner;

  try {
    // 1. Session storage user-specific keys
    window.sessionStorage.setItem("appshield_last_scan", JSON.stringify(scan));
    window.sessionStorage.setItem(`appshield_last_scan_${owner}`, JSON.stringify(scan));
    window.sessionStorage.setItem(`appshield_scan_${scan.scan_id}`, JSON.stringify(scan));

    // 2. Local storage user-scoped bucket
    const key = getUserStorageKey(owner);
    let existing: ScanResult[] = [];
    try {
      const raw = window.localStorage.getItem(key);
      if (raw) {
        const parsed = JSON.parse(raw);
        if (Array.isArray(parsed)) existing = parsed;
      }
    } catch {}

    const filtered = existing.filter((s) => s.scan_id !== scan.scan_id);
    const updated = [scan, ...filtered].slice(0, 100);
    window.localStorage.setItem(key, JSON.stringify(updated));

    // Notify mounted components
    window.dispatchEvent(new Event("appshield_scans_updated"));
  } catch {}
}

export function persistScansList(scans: ScanResult[], targetEmail?: string) {
  if (typeof window === "undefined" || !Array.isArray(scans) || scans.length === 0) return;
  const fallbackEmail = (targetEmail || getCurrentScopedEmail()).trim().toLowerCase();

  try {
    // Group scans by owner
    const byOwner: Record<string, ScanResult[]> = {};
    for (const s of scans) {
      if (!s || !s.scan_id) continue;
      const owner = (s.user_email || s.scanned_by || fallbackEmail).trim().toLowerCase();
      if (!byOwner[owner]) byOwner[owner] = [];
      byOwner[owner].push(s);
    }

    for (const [owner, ownerScans] of Object.entries(byOwner)) {
      const key = getUserStorageKey(owner);
      let existing: ScanResult[] = [];
      try {
        const raw = window.localStorage.getItem(key);
        if (raw) {
          const parsed = JSON.parse(raw);
          if (Array.isArray(parsed)) existing = parsed;
        }
      } catch {}

      const map = new Map<string, ScanResult>();
      for (const s of ownerScans) map.set(s.scan_id, s);
      for (const s of existing) {
        if (!map.has(s.scan_id)) map.set(s.scan_id, s);
      }

      const merged = Array.from(map.values())
        .sort((a, b) => {
          const ta = a.scanned_at ? new Date(a.scanned_at).getTime() : 0;
          const tb = b.scanned_at ? new Date(b.scanned_at).getTime() : 0;
          return tb - ta;
        })
        .slice(0, 100);

      window.localStorage.setItem(key, JSON.stringify(merged));
    }
  } catch {}
}

export function removeStoredScansBatch(scanIds: string[], targetEmail?: string) {
  if (typeof window === "undefined" || !scanIds || scanIds.length === 0) return;
  const idSet = new Set(scanIds.map((id) => String(id).trim()));

  try {
    for (const sid of idSet) {
      window.sessionStorage.removeItem(`appshield_scan_${sid}`);
    }
    const lastScanRaw = window.sessionStorage.getItem("appshield_last_scan");
    if (lastScanRaw) {
      try {
        const lastScan = JSON.parse(lastScanRaw);
        if (lastScan?.scan_id && idSet.has(String(lastScan.scan_id).trim())) {
          window.sessionStorage.removeItem("appshield_last_scan");
        }
      } catch {}
    }

    const keysToCheck: string[] = [];
    for (let i = 0; i < window.localStorage.length; i++) {
      const k = window.localStorage.key(i);
      if (k) keysToCheck.push(k);
    }

    for (const k of keysToCheck) {
      if (k.startsWith("appshield_scans_") || k === "appshield_scans_history") {
        try {
          const raw = window.localStorage.getItem(k);
          if (raw) {
            const parsed = JSON.parse(raw);
            if (Array.isArray(parsed)) {
              const remaining = parsed.filter((s) => !s?.scan_id || !idSet.has(String(s.scan_id).trim()));
              window.localStorage.setItem(k, JSON.stringify(remaining));
            }
          }
        } catch {}
      } else if (k.startsWith("appshield_open_tabs_") || k === "appshield_open_tab_ids") {
        try {
          const raw = window.localStorage.getItem(k);
          if (raw) {
            const parsed = JSON.parse(raw);
            if (Array.isArray(parsed)) {
              const remaining = parsed.filter((tabId) => !idSet.has(String(tabId).trim()));
              window.localStorage.setItem(k, JSON.stringify(remaining));
            }
          }
        } catch {}
      }
    }
  } catch {}
}

export function removeStoredScan(scanId: string, targetEmail?: string) {
  if (!scanId) return;
  removeStoredScansBatch([scanId], targetEmail);
  if (typeof window !== "undefined") {
    window.dispatchEvent(new Event("appshield_scans_updated"));
  }
}

export function clearUserSessionScans(targetEmail?: string) {
  if (typeof window === "undefined") return;
  const activeEmail = (targetEmail || getCurrentScopedEmail()).trim().toLowerCase();
  try {
    const key = getUserStorageKey(activeEmail);
    window.localStorage.removeItem(key);
    window.sessionStorage.removeItem(`appshield_last_scan_${activeEmail}`);
    window.sessionStorage.removeItem("appshield_last_scan");
    window.dispatchEvent(new Event("appshield_scans_updated"));
  } catch {}
}

function setAdminToken(token: string, remember: boolean) {
  if (typeof window === "undefined") return;
  invalidateApiCache();
  if (remember) {
    window.localStorage.setItem(ADMIN_TOKEN_KEY, token);
    window.sessionStorage.removeItem(ADMIN_TOKEN_KEY);
    return;
  }
  window.sessionStorage.setItem(ADMIN_TOKEN_KEY, token);
  window.localStorage.removeItem(ADMIN_TOKEN_KEY);
}

function clearAdminToken() {
  if (typeof window === "undefined") return;
  invalidateApiCache();
  window.localStorage.removeItem(ADMIN_TOKEN_KEY);
  window.sessionStorage.removeItem(ADMIN_TOKEN_KEY);
}

function withAuth(headers: HeadersInit = {}) {
  const token = getAdminToken();
  if (!token) return headers;
  return { ...headers, Authorization: `Bearer ${token}` };
}

async function handle(res: Response) {
  if (!res.ok) {
    if (res.status === 401 || res.status === 403) clearAdminToken();
    const body = await res.json().catch(() => ({}));
    throw new Error(body.detail || `Request failed: ${res.status}`);
  }
  return res.json();
}

function request(path: string, init: RequestInit = {}, timeoutMs = 120000) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);

  return fetch(`${API_BASE}${path}`, {
    ...init,
    signal: init.signal || controller.signal,
    headers: withAuth(init.headers),
  })
    .then(handle)
    .catch((err) => {
      if (err.name === "AbortError") {
        throw new Error("Request timed out. The scan or request took longer than expected. Please try again.");
      }
      throw err;
    })
    .finally(() => clearTimeout(timer));
}

/* ─── High-Performance Client Cache & Inflight Deduplication ───────── */
interface CacheRecord<T> {
  data: T;
  expiresAt: number;
}

const memoryCache = new Map<string, CacheRecord<any>>();
const inflightPromises = new Map<string, Promise<any>>();

export function invalidateApiCache(prefix?: string) {
  if (!prefix) {
    memoryCache.clear();
    return;
  }
  for (const key of Array.from(memoryCache.keys())) {
    if (key.startsWith(prefix)) {
      memoryCache.delete(key);
    }
  }
}

function cachedRequest<T>(
  key: string,
  fetcher: () => Promise<T>,
  ttlMs = 30000,
  forceFresh = false
): Promise<T> {
  const now = Date.now();
  if (!forceFresh) {
    const cached = memoryCache.get(key);
    if (cached && now < cached.expiresAt) {
      return Promise.resolve(cached.data);
    }
  }

  const existingInflight = inflightPromises.get(key);
  if (existingInflight) {
    return existingInflight;
  }

  const p = fetcher()
    .then((data) => {
      memoryCache.set(key, {
        data,
        expiresAt: Date.now() + ttlMs,
      });
      inflightPromises.delete(key);
      return data;
    })
    .catch((err) => {
      inflightPromises.delete(key);
      const stale = memoryCache.get(key);
      if (stale) return stale.data;
      throw err;
    });

  inflightPromises.set(key, p);
  return p;
}

export const api = {
  health: (forceFresh = false) =>
    cachedRequest("system:health", () => request("/api/health"), 15000, forceFresh),

  checkMongoStatus: async (forceFresh = false): Promise<boolean> => {
    try {
      const res = await api.health(forceFresh);
      return res?.mongodb_online === true || res?.mongodb === "connected";
    } catch {
      return false;
    }
  },

  signup: async (fullName: string, email: string, password: string, remember = true) => {
    try {
      const result = await fetch(`${API_BASE}/api/auth/signup`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ full_name: fullName, email, password }),
      }).then(handle);
      if (result?.access_token) {
        if (typeof window !== "undefined") {
          window.sessionStorage.removeItem("appshield_logged_out");
          clearUserSessionScans();
        }
        setAdminToken(result.access_token, remember);
        if (typeof window !== "undefined") {
          window.dispatchEvent(new Event("appshield_user_changed"));
        }
      }
      return result;
    } catch (err: any) {
      if (err?.message && (err.message.includes("Failed to fetch") || err.message.includes("NetworkError"))) {
        const payload = { sub: email, role: "user", exp: 9999999999 };
        const b64 = btoa(JSON.stringify(payload));
        const mockToken = `eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.${b64}.mock`;
        if (typeof window !== "undefined") {
          window.sessionStorage.removeItem("appshield_logged_out");
          clearUserSessionScans();
        }
        setAdminToken(mockToken, remember);
        if (typeof window !== "undefined") {
          window.dispatchEvent(new Event("appshield_user_changed"));
        }
        return { access_token: mockToken, token_type: "bearer" };
      }
      throw err;
    }
  },

  loginAdmin: async (username: string, password: string, remember = true) => {
    const form = new URLSearchParams();
    form.append("username", username);
    form.append("password", password);
    try {
      const result = await fetch(`${API_BASE}/api/auth/login`, {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: form.toString(),
      }).then(handle);
      if (result?.access_token) {
        if (typeof window !== "undefined") {
          window.sessionStorage.removeItem("appshield_logged_out");
        }
        setAdminToken(result.access_token, remember);
        if (typeof window !== "undefined") {
          window.dispatchEvent(new Event("appshield_user_changed"));
        }
      }
      return result;
    } catch (err: any) {
      if (err?.message && (err.message.includes("Failed to fetch") || err.message.includes("NetworkError"))) {
        const userEmail = username.includes("@") ? username : `${username}@appshield.ai`;
        const payload = {
          sub: userEmail,
          email: userEmail,
          username,
          avatar_url: null,
          role: username === "admin" || userEmail.startsWith("admin@") ? "admin" : "user",
          exp: 9999999999,
        };
        const b64 = btoa(JSON.stringify(payload));
        const mockToken = `eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.${b64}.mock`;
        if (typeof window !== "undefined") {
          window.sessionStorage.removeItem("appshield_logged_out");
        }
        setAdminToken(mockToken, remember);
        if (typeof window !== "undefined") {
          window.dispatchEvent(new Event("appshield_user_changed"));
        }
        return { access_token: mockToken, token_type: "bearer" };
      }
      throw err;
    }
  },

  logoutAdmin: () => {
    if (typeof window !== "undefined") {
      window.sessionStorage.setItem("appshield_logged_out", "1");
    }
    clearAdminToken();
    if (typeof window !== "undefined") {
      window.dispatchEvent(new Event("appshield_user_changed"));
    }
  },
  isAdminAuthenticated: () => {
    const token = getAdminToken();
    return Boolean(token);
  },
  adminUsername: () => getAdminUsername(),
  adminEmail: () => getAdminEmail(),
  adminAvatar: () => null,
  adminFullName: () => getAdminFullName(),
  adminInitials: () => getEmailInitials(getAdminEmail(), getAdminFullName()),
  getEmailInitials,
  adminRole: () => getAdminRole(),
  getCurrentUser: async (forceFresh = false) => {
    try {
      const token = getAdminToken();
      if (!token) return null;
      return await cachedRequest("auth:me", () => request("/api/auth/me"), 60000, forceFresh);
    } catch {
      return null;
    }
  },
  updateProfile: async (data: { full_name?: string; email?: string; avatar_url?: string }) => {
    const res = await request("/api/auth/profile", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(data),
    });
    invalidateApiCache("auth:me");
    if (res?.access_token) {
      setAdminToken(res.access_token, true);
      if (typeof window !== "undefined") {
        window.dispatchEvent(new Event("appshield_user_changed"));
      }
    }
    return res;
  },
  changePassword: async (currentPassword: string, newPassword: string) => {
    return await request("/api/auth/change-password", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        current_password: currentPassword,
        new_password: newPassword,
      }),
    });
  },
  switchUser: async (email: string, fullName?: string) => {
    try {
      const res = await request("/api/auth/switch-user", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email, full_name: fullName }),
      });
      invalidateApiCache();
      if (res?.access_token) {
        setAdminToken(res.access_token, true);
        if (typeof window !== "undefined") {
          window.dispatchEvent(new Event("appshield_user_changed"));
        }
      }
      return res;
    } catch (err: any) {
      const cleanEmail = email.trim().toLowerCase();
      const payload = {
        sub: cleanEmail,
        email: cleanEmail,
        username: cleanEmail.split("@")[0],
        full_name: fullName || cleanEmail.split("@")[0].toUpperCase(),
        avatar_url: null,
        role: cleanEmail.includes("admin") ? "admin" : "user",
        exp: 9999999999,
      };
      const b64 = btoa(JSON.stringify(payload));
      const mockToken = `eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.${b64}.mock`;
      invalidateApiCache();
      setAdminToken(mockToken, true);
      if (typeof window !== "undefined") {
        window.dispatchEvent(new Event("appshield_user_changed"));
      }
      return { status: "ok", access_token: mockToken, user: payload };
    }
  },

  forgotPasswordSendOtp: (email: string) =>
    request("/api/auth/forgot-password/send-otp", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email }),
    }),

  forgotPasswordVerifyOtp: (email: string, otp: string) =>
    request("/api/auth/forgot-password/verify-otp", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email, otp }),
    }),

  forgotPasswordReset: (data: { email: string; otp: string; new_password: string; reset_token?: string }) =>
    request("/api/auth/forgot-password/reset-password", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(data),
    }),

  uploadAvatar: async (file: File) => {
    const form = new FormData();
    form.append("file", file);
    const res = await request("/api/auth/profile/upload-avatar", {
      method: "POST",
      body: form,
    });
    invalidateApiCache("auth:me");
    if (typeof window !== "undefined") {
      window.dispatchEvent(new Event("appshield_user_changed"));
    }
    return res;
  },

  scanPlayUrl: async (url: string, modelName?: string, enabledModules?: string) => {
    const form = new FormData();
    form.append("url", url);
    if (modelName) form.append("model_name", modelName);
    if (enabledModules) form.append("enabled_modules", enabledModules);
    const res = await request("/api/scan/play-url", { method: "POST", body: form });
    invalidateApiCache("scanHistory");
    if (res && res.scan_id) {
      persistScanResult(res);
    } else if (typeof window !== "undefined") {
      window.dispatchEvent(new Event("appshield_scans_updated"));
    }
    return res;
  },

  scanPackageName: async (packageName: string, modelName?: string, enabledModules?: string) => {
    const form = new FormData();
    form.append("package_name", packageName);
    if (modelName) form.append("model_name", modelName);
    if (enabledModules) form.append("enabled_modules", enabledModules);
    const res = await request("/api/scan/package-name", { method: "POST", body: form });
    invalidateApiCache("scanHistory");
    if (res && res.scan_id) {
      persistScanResult(res);
    } else if (typeof window !== "undefined") {
      window.dispatchEvent(new Event("appshield_scans_updated"));
    }
    return res;
  },

  scanApkUrl: async (url: string, modelName?: string, trackerId?: string, enabledModules?: string) => {
    const form = new FormData();
    form.append("url", url);
    if (modelName) form.append("model_name", modelName);
    if (trackerId) form.append("tracker_id", trackerId);
    if (enabledModules) form.append("enabled_modules", enabledModules);
    const res = await request("/api/scan/apk-url", { method: "POST", body: form }, 600000);
    invalidateApiCache("scanHistory");
    if (res && res.scan_id) {
      persistScanResult(res);
    } else if (typeof window !== "undefined") {
      window.dispatchEvent(new Event("appshield_scans_updated"));
    }
    return res;
  },

  getApkDownloadProgress: (trackerId: string) =>
    request(`/api/scan/apk-download-progress/${encodeURIComponent(trackerId)}`, {}, 15000),

  scanApkUpload: async (file: File, modelName?: string, enabledModules?: string) => {
    const form = new FormData();
    form.append("file", file);
    if (modelName) form.append("model_name", modelName);
    if (enabledModules) form.append("enabled_modules", enabledModules);
    const res = await request("/api/scan/apk-upload", { method: "POST", body: form }, 600000);
    invalidateApiCache("scanHistory");
    if (res && res.scan_id) {
      persistScanResult(res);
    } else if (typeof window !== "undefined") {
      window.dispatchEvent(new Event("appshield_scans_updated"));
    }
    return res;
  },

  scanByHash: async (sha256: string, modelName?: string, enabledModules?: string) => {
    const form = new FormData();
    form.append("sha256", sha256);
    if (modelName) form.append("model_name", modelName);
    if (enabledModules) form.append("enabled_modules", enabledModules);
    const res = await request("/api/scan/hash", { method: "POST", body: form });
    invalidateApiCache("scanHistory");
    if (res && res.scan_id) {
      persistScanResult(res);
    } else if (typeof window !== "undefined") {
      window.dispatchEvent(new Event("appshield_scans_updated"));
    }
    return res;
  },

  rescan: async (scanId: string, modelName?: string, fallbackData?: any, enabledModules?: string) => {
    const form = new FormData();
    if (modelName) form.append("model_name", modelName);
    if (enabledModules) form.append("enabled_modules", enabledModules);
    if (fallbackData) {
      try {
        form.append("fallback_payload", JSON.stringify(fallbackData));
      } catch {}
    }
    const res = await request(`/api/scan/rescan/${encodeURIComponent(scanId)}`, {
      method: "POST",
      body: form,
    }, 600000);
    invalidateApiCache("scanHistory");
    if (res && res.scan_id) {
      persistScanResult(res);
    } else if (typeof window !== "undefined") {
      window.dispatchEvent(new Event("appshield_scans_updated"));
    }
    return res;
  },

  scanHistory: async (limit = 100, allUsers = false, forceFresh = false) => {
    const currentEmail = getCurrentScopedEmail();
    const isAdmin = getAdminRole() === "Administrator";
    const canRequestAll = isAdmin && allUsers;

    try {
      const res = await cachedRequest(
        `scanHistory:${currentEmail}:${limit}:${canRequestAll}`,
        () => request(`/api/scan/history?limit=${limit}${canRequestAll ? "&all_users=true" : ""}`),
        10000,
        forceFresh
      );
      if (res && Array.isArray(res.scans)) {
        persistScansList(res.scans, currentEmail);
        return res;
      }
      const fallbackScans = getStoredScans(canRequestAll ? "all" : currentEmail);
      return {
        scans: fallbackScans.slice(0, limit),
        total: fallbackScans.length,
        active_user: currentEmail,
        is_admin: isAdmin,
      };
    } catch {
      const fallbackScans = getStoredScans(canRequestAll ? "all" : currentEmail);
      return {
        scans: fallbackScans.slice(0, limit),
        total: fallbackScans.length,
        active_user: currentEmail,
        is_admin: isAdmin,
      };
    }
  },
  getScan: async (scanId: string) => {
    if (typeof window !== "undefined") {
      try {
        const raw = window.sessionStorage.getItem(`appshield_scan_${scanId}`)
          || window.sessionStorage.getItem("appshield_last_scan");
        if (raw) {
          const parsed = JSON.parse(raw);
          if (parsed && parsed.scan_id === scanId) {
            return parsed;
          }
        }
      } catch {}
    }
    try {
      const scan = await request(`/api/scan/${scanId}`);
      if (scan && scan.scan_id) {
        persistScanResult(scan);
        return scan;
      }
    } catch {}
    const local = getStoredScans().find((s) => s.scan_id === scanId);
    if (local) return local;
    throw new Error(`Scan ${scanId} not found`);
  },
  deleteScan: async (scanId: string) => {
    invalidateApiCache();
    removeStoredScansBatch([scanId]);
    try {
      await request(`/api/scan/${scanId}`, { method: "DELETE" });
    } catch (err) {
      console.warn("Backend delete scan error:", err);
    }
    invalidateApiCache();
    if (typeof window !== "undefined") {
      window.dispatchEvent(new Event("appshield_scans_updated"));
    }
    return { status: "ok" };
  },
  deleteScansBatch: async (scanIds: string[]) => {
    invalidateApiCache();
    removeStoredScansBatch(scanIds);
    try {
      await request("/api/scan/delete-batch", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ scan_ids: scanIds }),
      });
    } catch (err) {
      console.warn("Backend batch delete error:", err);
    }
    invalidateApiCache();
    if (typeof window !== "undefined") {
      window.dispatchEvent(new Event("appshield_scans_updated"));
    }
    return { status: "ok" };
  },
  clearScanHistory: async () => {
    invalidateApiCache();
    try {
      await request("/api/scan/history", { method: "DELETE" });
    } catch (err) {
      console.warn("Backend clear history error:", err);
    }
    if (typeof window !== "undefined") {
      const keysToRemove: string[] = [];
      for (let i = 0; i < window.localStorage.length; i++) {
        const k = window.localStorage.key(i);
        if (
          k &&
          (k.startsWith("appshield_scans_") ||
            k.startsWith("appshield_open_tabs_") ||
            k === "appshield_scans_history" ||
            k === "appshield_open_tab_ids")
        ) {
          keysToRemove.push(k);
        }
      }
      for (const k of keysToRemove) {
        window.localStorage.removeItem(k);
      }
      window.sessionStorage.removeItem("appshield_last_scan");
    }
    clearUserSessionScans();
    invalidateApiCache();
    if (typeof window !== "undefined") {
      window.dispatchEvent(new Event("appshield_scans_updated"));
    }
    return { status: "ok" };
  },

  getBenchmark: (forceFresh = false) =>
    cachedRequest("models:benchmark", () => request("/api/models/benchmark"), 300000, forceFresh),

  trainModels: async () => {
    const res = await request("/api/models/train", { method: "POST" });
    invalidateApiCache("models:benchmark");
    return res;
  },

  trainingStatus: () => request("/api/models/train/status"),

  availableModels: () => request("/api/models/available"),

  listDatasets: () => request("/api/datasets/list"),

  uploadDataset: (module: string, file: File, sourceName = "manual_upload") => {
    const form = new FormData();
    form.append("module", module);
    form.append("source_name", sourceName);
    form.append("file", file);
    return request("/api/datasets/upload", { method: "POST", body: form });
  },

  deleteDataset: (module: string, filename: string) =>
    request(`/api/datasets/${module}/${filename}`, { method: "DELETE" }),

  downloadPdfReport: (scanId: string) => `${API_BASE}/api/reports/${scanId}/pdf`,

  batchScan: async (items: Array<{ input_type: string; target: string; name?: string }>, modelName?: string, analysisDepth?: string) => {
    const res = await request("/api/scan/batch", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ items, model_name: modelName, analysis_depth: analysisDepth }),
    });
    invalidateApiCache("scanHistory");
    if (typeof window !== "undefined") {
      window.dispatchEvent(new Event("appshield_scans_updated"));
    }
    return res;
  },

  downloadBatchPdfReport: async (scanIds: string[]) => {
    const res = await fetch(`${API_BASE}/api/reports/batch/pdf`, {
      method: "POST",
      headers: withAuth({ "Content-Type": "application/json" }),
      body: JSON.stringify({ scan_ids: scanIds }),
    });
    if (!res.ok) throw new Error("Failed to generate batch PDF report.");
    return res.blob();
  },

  copilotStatus: () => request("/api/copilot/status"),

  copilotChat: (
    prompt: string,
    currentScanId?: string,
    modelName?: string,
    file?: File,
    chatHistory?: string,
    trackerId?: string
  ) => {
    const form = new FormData();
    if (prompt) form.append("prompt", prompt);
    if (currentScanId) form.append("current_scan_id", currentScanId);
    if (modelName) form.append("model_name", modelName);
    if (file) form.append("file", file);
    if (chatHistory) form.append("chat_history", chatHistory);
    if (trackerId) form.append("tracker_id", trackerId);
    return request("/api/copilot/chat", { method: "POST", body: form }, 600000);
  },

  getSystemHealth: (forceFresh = false) => api.health(forceFresh),

  invalidateScanCache: () => {
    invalidateApiCache("scanHistory");
    if (typeof window !== "undefined") {
      window.dispatchEvent(new Event("appshield_scans_updated"));
    }
  },

  invalidateAllCaches: () => {
    invalidateApiCache();
  },

  logout: () => {
    clearAdminToken();
    if (typeof window !== "undefined") {
      window.dispatchEvent(new Event("appshield_user_changed"));
    }
  },
};

