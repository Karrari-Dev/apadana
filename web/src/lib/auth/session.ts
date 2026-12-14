const ADMIN_KEY = "apadana_admin";
const CSRF_KEY = "apadana_csrf";

export interface AdminProfile {
  id: number;
  username: string;
  role: string;
  permissions?: string[];
}

export interface AuthSession {
  admin: AdminProfile;
}

export function getStoredAdmin(): AdminProfile | null {
  if (typeof window === "undefined") return null;
  const rawAdmin = sessionStorage.getItem(ADMIN_KEY);
  if (!rawAdmin) return null;
  try {
    return JSON.parse(rawAdmin) as AdminProfile;
  } catch {
    return null;
  }
}

export function storeCsrfToken(token: string): void {
  if (typeof window === "undefined") return;
  sessionStorage.setItem(CSRF_KEY, token);
}

export function getStoredCsrfToken(): string | null {
  if (typeof window === "undefined") return null;
  const raw = sessionStorage.getItem(CSRF_KEY);
  if (!raw) return null;
  const trimmed = raw.trim();
  return trimmed || null;
}

function cookieValue(name: string): string | null {
  const match = document.cookie.match(new RegExp(`(?:^|;\\s*)${name}=([^;]*)`));
  if (!match?.[1]) return null;
  return decodeURIComponent(match[1]);
}

export function readCsrfToken(): string | null {
  const stored = getStoredCsrfToken();
  if (typeof document === "undefined") return stored;
  const admin = cookieValue("apadana_csrf");
  const reseller = cookieValue("apadana_reseller_csrf");
  if (stored && (stored === admin || stored === reseller)) return stored;
  if (admin && !reseller) return admin;
  if (reseller && !admin) return reseller;
  return stored || admin || reseller;
}

export function storeAdmin(admin: AdminProfile): void {
  sessionStorage.setItem(ADMIN_KEY, JSON.stringify(admin));
}

export function clearSession(): void {
  if (typeof window === "undefined") return;
  sessionStorage.removeItem(ADMIN_KEY);
  sessionStorage.removeItem(CSRF_KEY);
}


export function hasSession(): boolean {
  return Boolean(getStoredAdmin());
}

export interface AuthProvider {
  isAuthenticated(): boolean;
  login(admin: AdminProfile, csrfToken?: string | null): void;
  logout(): void;
}

export const panelAuth: AuthProvider = {
  isAuthenticated() {
    return hasSession();
  },
  login(admin, csrfToken) {
    storeAdmin(admin);
    if (csrfToken) {
      storeCsrfToken(csrfToken);
    }
  },
  logout() {
    clearSession();
  },
};

export const apiKeyAuth = panelAuth;
