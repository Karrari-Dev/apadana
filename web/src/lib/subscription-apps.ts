export type ClientPlatform = "ios" | "android" | "windows" | "macos" | "linux" | "unknown";

export function detectClientPlatform(userAgent = ""): ClientPlatform {
  const ua = userAgent || (typeof navigator !== "undefined" ? navigator.userAgent : "");
  if (/iPhone|iPad|iPod/i.test(ua) || (/\bMac OS X\b/i.test(ua) && /Mobile/i.test(ua))) {
    return "ios";
  }
  if (/Android/i.test(ua)) return "android";
  if (/Windows/i.test(ua)) return "windows";
  if (/Mac OS X|Macintosh/i.test(ua)) return "macos";
  if (/Linux|CrOS/i.test(ua)) return "linux";
  return "unknown";
}

export const PLATFORM_ORDER: Exclude<ClientPlatform, "unknown">[] = [
  "ios",
  "android",
  "windows",
  "macos",
  "linux",
];

export function telegramHref(value: string): string | null {
  const text = value.trim();
  if (!text) return null;
  const username = /^[A-Za-z][A-Za-z0-9_]{4,31}$/.test(text) ? `@${text}` : text;
  if (username.startsWith("@") && /^@[A-Za-z][A-Za-z0-9_]{4,31}$/.test(username)) {
    return `https://t.me/${username.slice(1)}`;
  }
  const prefixes = [
    "https://www.telegram.me/",
    "http://www.telegram.me/",
    "https://telegram.me/",
    "http://telegram.me/",
    "telegram.me/",
    "https://www.t.me/",
    "http://www.t.me/",
    "https://t.me/",
    "http://t.me/",
    "t.me/",
  ];
  let tme = text;
  const lower = text.toLowerCase();
  for (const prefix of prefixes) {
    if (lower.startsWith(prefix)) {
      tme = `https://t.me/${text.slice(prefix.length)}`;
      break;
    }
  }
  if (/^https:\/\/t\.me\/[A-Za-z0-9_+=/.-]{3,128}(?:\?[A-Za-z0-9_=&%.-]{0,128})?$/.test(tme)) {
    return tme;
  }
  return null;
}

export function httpsHref(value: string): string | null {
  const text = value.trim();
  if (!text || /\s/.test(text)) return null;
  if (/[\u0000-\u001f\u007f<>"'\\\u2028\u2029]/.test(text)) return null;
  try {
    const parsed = new URL(text);
    if (parsed.protocol !== "https:") return null;
    if (parsed.username || parsed.password) return null;
    if (parsed.hash) return null;
    return text;
  } catch {
    return null;
  }
}

const OFFICIAL_APP_URLS = {
  openvpn: {
    ios: "https://apps.apple.com/us/app/openvpn-connect/id590379981",
    android: "https://play.google.com/store/apps/details?id=net.openvpn.openvpn",
    windows: "https://openvpn.net/client/",
    macos: "https://openvpn.net/client/",
    linux: "https://openvpn.net/connect-docs/linux-clients/",
  },
  wireguard: {
    ios: "https://apps.apple.com/us/app/wireguard/id1441195209",
    android: "https://play.google.com/store/apps/details?id=com.wireguard.android",
    windows: "https://download.wireguard.com/windows-client/wireguard-installer.exe",
    macos: "https://apps.apple.com/app/id1451685025",
    linux: "https://www.wireguard.com/install/",
  },
  anyconnect: {
    ios: "https://apps.apple.com/us/app/cisco-secure-client/id1135064690",
    android: "https://play.google.com/store/apps/details?id=com.cisco.anyconnect.vpn.android.avf",
    windows: "https://software.cisco.com/download/home/283000185",
    macos: "https://software.cisco.com/download/home/283000185",
    linux: "https://software.cisco.com/download/home/283000185",
  },
  l2tp: {
    ios: "https://support.apple.com/en-us/guide/deployment/dep73d1b38bc/web",
    android: "https://support.google.com/android/answer/9089766?hl=en",
    windows: "https://support.microsoft.com/en-us/windows/experience/connectivity-networking/connect-to-a-vpn-in-windows",
    macos: "https://support.apple.com/en-us/guide/mac-help/mchlp2963/mac",
    linux: "https://github.com/nm-l2tp/NetworkManager-l2tp",
  },
} as const;

export type AppProtocol = keyof typeof OFFICIAL_APP_URLS;

export function displayAppHref(
  stored: string | null | undefined,
  protocol: AppProtocol,
  platform: Exclude<ClientPlatform, "unknown">,
  hidden = false,
): string | null {
  if (hidden) return null;
  const text = (stored ?? "").trim();
  if (text) return httpsHref(text);
  return httpsHref(OFFICIAL_APP_URLS[protocol][platform]);
}

export function primaryAppPlatform(
  row: Partial<Record<Exclude<ClientPlatform, "unknown">, string>> | undefined,
  detected: ClientPlatform,
): Exclude<ClientPlatform, "unknown"> | null {
  if (!row) return null;
  if (detected !== "unknown" && httpsHref(row[detected] ?? "")) return detected;
  if (detected === "unknown") return null;
  return PLATFORM_ORDER.find((p) => Boolean(httpsHref(row[p] ?? ""))) ?? null;
}
