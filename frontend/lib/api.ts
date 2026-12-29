/**
 * Thin API client for the FastAPI backend.
 * Set NEXT_PUBLIC_API_URL in .env.local (defaults to localhost:8000).
 */
import { ScanResult } from "./types";

const RAW_ENV_API_URL = (process.env.NEXT_PUBLIC_API_URL || "").trim();
const API_BASE = (() => {
  if (RAW_ENV_API_URL) {
    return RAW_ENV_API_URL.replace("localhost", "127.0.0.1").replace(/\/+$/, "");
  }
  if (typeof window !== "undefined") {
    const h = window.location.hostname;
    if (h === "localhost" || h === "127.0.0.1") {
      return "http://127.0.0.1:8000";
    }
    return "";
  }
  return "http://127.0.0.1:8000";
})();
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
  const appNameLower = (scan.app_name || "").toLowerCase();
  const pkgLower = (scan.package_name || "").toLowerCase();
  const isWhatsAppClone = (appNameLower.includes("whatsapp") || pkgLower.includes("whatsapp")) && pkgLower !== "com.whatsapp";
  const isKnownMod =
    isWhatsAppClone ||
    ["gbwhatsapp", "yowhatsapp", "fmwhatsapp", "whatsappplus", "aerowhatsapp", "ogwhatsapp", "instander", "revanced", "lucky.patcher"].some(
      (term) => pkgLower.includes(term) || appNameLower.includes(term)
    );
  if (isKnownMod || scan.critical_override) {
    return false;
  }

  // Any application possessing a valid Google Play Store URL or standard package identifier can be refreshed via real-time Play Store telemetry
  const hasPlayUrl = Boolean(scan.metadata?.play_url || scan.input_type === "play_url");
  const hasPackagePattern = /^[a-zA-Z][a-zA-Z0-9_]*(?:\.[a-zA-Z0-9_]+)+$/.test(pkgLower);
  return Boolean(hasPlayUrl || hasPackagePattern);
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
    } catch { }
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
              if (scanOwner === activeEmail) {
                scansMap.set(item.scan_id, item);
              }
            }
          }
        }
      }
    } catch { }

    // Check user-scoped session cache only
    try {
      const sessionKey = `appshield_last_scan_${activeEmail}`;
      const raw = window.sessionStorage.getItem(sessionKey);
      if (raw) {
        const parsed = JSON.parse(raw);
        if (parsed && parsed.scan_id && !scansMap.has(parsed.scan_id)) {
          const scanOwner = (parsed.user_email || parsed.scanned_by || "").trim().toLowerCase();
          if (scanOwner === activeEmail) {
            scansMap.set(parsed.scan_id, parsed);
          }
        }
      }
    } catch { }
  }

  const allScans = Array.from(scansMap.values());
  allScans.sort((a, b) => {
    const ta = a.scanned_at ? new Date(a.scanned_at).getTime() : 0;
    const tb = b.scanned_at ? new Date(b.scanned_at).getTime() : 0;
    return tb - ta;
  });

  return deduplicateAppScans(allScans);
}

export function deduplicateAppScans(scans: ScanResult[]): ScanResult[] {
  if (!Array.isArray(scans)) return [];
  const seenPkgs = new Set<string>();
  const seenIds = new Set<string>();
  const deduped: ScanResult[] = [];

  for (const s of scans) {
    if (!s) continue;
    const id = (s.scan_id || "").trim();
    const pkg = (s.package_name || "").trim().toLowerCase();

    if (id && seenIds.has(id)) continue;
    if (pkg && seenPkgs.has(pkg)) continue;

    if (id) seenIds.add(id);
    if (pkg) seenPkgs.add(pkg);
    deduped.push(s);
  }
  return deduped;
}

export function persistScanResult(scan: ScanResult, explicitEmail?: string) {
  if (typeof window === "undefined" || !scan || !scan.scan_id) return;
  const owner = (explicitEmail || scan.user_email || scan.scanned_by || getCurrentScopedEmail()).trim().toLowerCase();
  scan.user_email = owner;
  scan.scanned_by = owner;

  try {
    // 1. Session storage user-specific keys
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
    } catch { }

    const scanPkg = (scan.package_name || "").trim().toLowerCase();
    const filtered = existing.filter((s) => {
      if (!s || s.scan_id === scan.scan_id) return false;
      const sPkg = (s.package_name || "").trim().toLowerCase();
      if (scanPkg && sPkg && scanPkg === sPkg) return false;
      return true;
    });
    const updated = deduplicateAppScans([scan, ...filtered]).slice(0, 100);
    window.localStorage.setItem(key, JSON.stringify(updated));

    // Notify mounted components
    window.dispatchEvent(new Event("appshield_scans_updated"));
  } catch { }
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
      } catch { }

      const map = new Map<string, ScanResult>();
      for (const s of ownerScans) map.set(s.scan_id, s);
      for (const s of existing) {
        if (!map.has(s.scan_id)) map.set(s.scan_id, s);
      }

      const merged = deduplicateAppScans(
        Array.from(map.values()).sort((a, b) => {
          const ta = a.scanned_at ? new Date(a.scanned_at).getTime() : 0;
          const tb = b.scanned_at ? new Date(b.scanned_at).getTime() : 0;
          return tb - ta;
        })
      ).slice(0, 100);

      // Compact payloads to ensure smooth JSON serialization and prevent browser localStorage quota exhaustion
      const compactScans = merged.map((s) => {
        if (!s) return s;
        const copy: any = { ...s };
        if (Array.isArray(copy.reviews) && copy.reviews.length > 5) {
          copy.reviews = copy.reviews.slice(0, 5);
        }
        if (Array.isArray(copy.screenshots) && copy.screenshots.length > 6) {
          copy.screenshots = copy.screenshots.slice(0, 6);
        }
        return copy;
      });

      window.localStorage.setItem(key, JSON.stringify(compactScans));
    }
  } catch { }
}

export function removeStoredScansBatch(scanIds: string[], targetEmail?: string) {
  if (typeof window === "undefined" || !scanIds || scanIds.length === 0) return;
  const idSet = new Set(scanIds.map((id) => String(id).trim()));

  try {
    for (const sid of idSet) {
      window.sessionStorage.removeItem(`appshield_scan_${sid}`);
    }
    const sessionKeysToCheck: string[] = [];
    for (let i = 0; i < window.sessionStorage.length; i++) {
      const sk = window.sessionStorage.key(i);
      if (sk && (sk === "appshield_last_scan" || sk.startsWith("appshield_last_scan_"))) {
        sessionKeysToCheck.push(sk);
      }
    }
    for (const sk of sessionKeysToCheck) {
      const raw = window.sessionStorage.getItem(sk);
      if (!raw) continue;
      try {
        const lastScan = JSON.parse(raw);
        if (lastScan?.scan_id && idSet.has(String(lastScan.scan_id).trim())) {
          window.sessionStorage.removeItem(sk);
        }
      } catch { }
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
        } catch { }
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
        } catch { }
      }
    }
  } catch { }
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
  } catch { }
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
    if (res.status === 401) clearAdminToken();
    const body = await res.json().catch(() => ({}));
    const err: any = new Error(body.detail || `Request failed: ${res.status}`);
    err.status = res.status;
    const retryHeader = Number(res.headers.get("Retry-After") || "0");
    if (Number.isFinite(retryHeader) && retryHeader > 0) {
      err.retryAfter = retryHeader;
    }
    throw err;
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
      if (!forceFresh) {
        const stale = memoryCache.get(key);
        if (stale) return stale.data;
      }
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
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 30000);
    try {
      const result = await fetch(`${API_BASE}/api/auth/signup`, {
        method: "POST",
        signal: controller.signal,
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ full_name: fullName, email, password }),
      }).then(handle);
      if (result?.access_token) {
        setAdminToken(result.access_token, remember);
        if (typeof window !== "undefined") {
          window.sessionStorage.removeItem("appshield_logged_out");
          clearUserSessionScans();
          window.dispatchEvent(new Event("appshield_user_changed"));
        }
      }
      return result;
    } catch (err: any) {
      if (err?.name === "AbortError") {
        throw new Error("Sign up request timed out. Please try again.");
      }
      throw err;
    } finally {
      clearTimeout(timer);
    }
  },

  loginAdmin: async (username: string, password: string, remember = true) => {
    const form = new URLSearchParams();
    form.append("username", username);
    form.append("password", password);
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 30000);
    try {
      const result = await fetch(`${API_BASE}/api/auth/login`, {
        method: "POST",
        signal: controller.signal,
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: form.toString(),
      }).then(handle);
      if (result?.access_token) {
        invalidateApiCache();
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
      if (err?.name === "AbortError") {
        throw new Error("Login request timed out. Please verify the backend server is reachable.");
      }
      throw err;
    } finally {
      clearTimeout(timer);
    }
  },

  exchangeGoogleOAuthCode: async (code: string, remember = true) => {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 15000);
    try {
      const result = await fetch(`${API_BASE}/api/auth/google/exchange`, {
        method: "POST",
        signal: controller.signal,
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ code }),
      }).then(handle);
      if (result?.access_token) {
        invalidateApiCache();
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
      if (err?.name === "AbortError") {
        throw new Error("Google sign-in verification timed out. Please try again.");
      }
      throw err;
    } finally {
      clearTimeout(timer);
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
    if (!token) return false;
    const payload = getAdminPayload();
    if (!payload) {
      clearAdminToken();
      return false;
    }
    if (typeof payload.exp === "number" && payload.exp * 1000 <= Date.now()) {
      clearAdminToken();
      return false;
    }
    return true;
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

  searchPlayStore: async (
    query: string,
    limit: number = 6,
    signal?: AbortSignal
  ): Promise<Array<{
    package_name: string;
    app_name: string;
    app_icon?: string;
    developer?: string;
    score?: number;
    play_url: string;
  }>> => {
    const q = query.trim();
    if (!q || q.length < 2) return [];
    const cacheKey = `play_search:${q.toLowerCase()}:${limit}`;
    const cached = memoryCache.get(cacheKey);
    if (cached && Date.now() < cached.expiresAt) {
      return cached.data;
    }
    try {
      const res = await request(
        `/api/scan/search-playstore?q=${encodeURIComponent(q)}&limit=${limit}`,
        { method: "GET", signal },
        6500
      );
      const results = Array.isArray(res?.results) ? res.results : [];
      memoryCache.set(cacheKey, { data: results, expiresAt: Date.now() + 120000 });
      return results;
    } catch (err: any) {
      if (err?.name === "AbortError") throw err;
      return [];
    }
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

    // If fallbackData is omitted, attempt auto-resolution from client storage
    if (!fallbackData && typeof window !== "undefined") {
      try {
        const cachedRaw = window.sessionStorage.getItem(`appshield_scan_${scanId}`);
        if (cachedRaw) {
          fallbackData = JSON.parse(cachedRaw);
        } else {
          fallbackData = getStoredScans().find((s) => s.scan_id === scanId);
        }
      } catch { }
    }

    if (fallbackData) {
      try {
        form.append("fallback_payload", JSON.stringify(fallbackData));
      } catch { }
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
    const activeEmail = getCurrentScopedEmail();
    const isAdmin = getAdminRole() === "Administrator";
    if (typeof window !== "undefined") {
      try {
        const raw = window.sessionStorage.getItem(`appshield_scan_${scanId}`)
          || window.sessionStorage.getItem(`appshield_last_scan_${activeEmail}`);
        if (raw) {
          const parsed = JSON.parse(raw);
          const owner = (parsed?.user_email || parsed?.scanned_by || "").trim().toLowerCase();
          if (parsed && parsed.scan_id === scanId && (isAdmin || (owner && owner === activeEmail))) {
            return parsed;
          }
        }
      } catch { }
    }
    try {
      const scan = await request(`/api/scan/${encodeURIComponent(scanId)}`);
      if (scan && scan.scan_id) {
        persistScanResult(scan);
        return scan;
      }
    } catch { }
    const local = getStoredScans().find((s) => s.scan_id === scanId);
    if (local) return local;
    throw new Error(`Scan ${scanId} not found`);
  },
  deleteScan: async (scanId: string) => {
    invalidateApiCache();
    removeStoredScansBatch([scanId]);
    try {
      await request(`/api/scan/${encodeURIComponent(scanId)}`, { method: "DELETE" });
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
    const activeEmail = getCurrentScopedEmail();
    const isAdmin = getAdminRole() === "Administrator";
    invalidateApiCache();
    try {
      await request("/api/scan/history", { method: "DELETE" });
    } catch (err) {
      console.warn("Backend clear history error:", err);
    }
    if (typeof window !== "undefined") {
      if (isAdmin) {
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
        const sessionKeys: string[] = [];
        for (let i = 0; i < window.sessionStorage.length; i++) {
          const sk = window.sessionStorage.key(i);
          if (sk && (sk.startsWith("appshield_scan_") || sk.startsWith("appshield_last_scan"))) {
            sessionKeys.push(sk);
          }
        }
        for (const sk of sessionKeys) {
          window.sessionStorage.removeItem(sk);
        }
      } else {
        window.localStorage.removeItem(getUserStorageKey(activeEmail));
        window.localStorage.removeItem(`appshield_open_tabs_${activeEmail}`);
        const sessionKeys: string[] = [];
        for (let i = 0; i < window.sessionStorage.length; i++) {
          const sk = window.sessionStorage.key(i);
          if (!sk) continue;
          if (sk === `appshield_last_scan_${activeEmail}`) {
            sessionKeys.push(sk);
          } else if (sk.startsWith("appshield_scan_")) {
            try {
              const raw = window.sessionStorage.getItem(sk);
              const parsed = raw ? JSON.parse(raw) : null;
              const owner = (parsed?.user_email || parsed?.scanned_by || "").trim().toLowerCase();
              if (owner === activeEmail) sessionKeys.push(sk);
            } catch { }
          }
        }
        for (const sk of sessionKeys) {
          window.sessionStorage.removeItem(sk);
        }
      }
    }
    clearUserSessionScans(activeEmail);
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
    request(`/api/datasets/${encodeURIComponent(module)}/${encodeURIComponent(filename)}`, { method: "DELETE" }),

  downloadPdfReport: (scanId: string) => `${API_BASE}/api/reports/${encodeURIComponent(scanId)}/pdf`,

  downloadPdfReportBlob: async (scanId: string): Promise<Blob> => {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 120000);
    try {
      const res = await fetch(`${API_BASE}/api/reports/${encodeURIComponent(scanId)}/pdf`, {
        method: "GET",
        signal: controller.signal,
        headers: withAuth(),
      });
      if (!res.ok) throw new Error("Failed to generate PDF report.");
      return await res.blob();
    } finally {
      clearTimeout(timer);
    }
  },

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
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 120000);
    try {
      const res = await fetch(`${API_BASE}/api/reports/batch/pdf`, {
        method: "POST",
        signal: controller.signal,
        headers: withAuth({ "Content-Type": "application/json" }),
        body: JSON.stringify({ scan_ids: scanIds }),
      });
      if (!res.ok) throw new Error("Failed to generate batch PDF report.");
      return await res.blob();
    } finally {
      clearTimeout(timer);
    }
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
    api.logoutAdmin();
  },
};

