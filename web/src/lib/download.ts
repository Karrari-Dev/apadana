import { qrPngBlob } from "@/lib/qr";

function mimeTypeForFilename(filename: string): string {
  const dot = filename.lastIndexOf(".");
  const ext = dot >= 0 ? filename.slice(dot).toLowerCase() : "";

  switch (ext) {
    case ".ovpn":
    case ".conf":
    case ".anyconnect":
    case ".l2tp":
      return "application/octet-stream";
    default:
      return "text/plain;charset=utf-8";
  }
}

export function safeDownloadBasename(name: string, fallback = "download"): string {
  const cleaned = name
    .replace(/\.png$/i, "")
    .replace(/[<>:"/\\|?*\u0000-\u001f]+/g, "-")
    .replace(/\s+/g, "-")
    .replace(/-+/g, "-")
    .replace(/^[-.]+|[-.]+$/g, "")
    .slice(0, 80);
  return cleaned || fallback;
}

export function downloadBlob(filename: string, blob: Blob) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  a.style.display = "none";
  document.body.appendChild(a);
  a.click();

  window.setTimeout(() => {
    a.remove();
    URL.revokeObjectURL(url);
  }, 150);
}

export async function downloadQrPng(filename: string, payload: string, size = 512) {
  const base = safeDownloadBasename(filename, "qr");
  const blob = await qrPngBlob(payload, size);
  downloadBlob(`${base}.png`, blob);
}

export function downloadText(filename: string, content: string) {
  const blob = new Blob([content], { type: mimeTypeForFilename(filename) });
  downloadBlob(filename, blob);
}
