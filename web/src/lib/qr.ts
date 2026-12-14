import QRCode from "qrcode";

export type QrRenderOptions = {
  size?: number;
  margin?: number;
  errorCorrectionLevel?: "L" | "M" | "Q" | "H";
};

export async function qrDataUrl(payload: string, options: QrRenderOptions = {}): Promise<string> {
  const size = options.size ?? 220;
  const margin = options.margin ?? 1;
  return QRCode.toDataURL(payload, {
    width: size,
    margin,
    errorCorrectionLevel: options.errorCorrectionLevel ?? "M",
    color: { dark: "#000000", light: "#ffffff" },
  });
}


export async function qrPngBlob(payload: string, size = 512): Promise<Blob> {
  const dataUrl = await qrDataUrl(payload, { size, margin: 1 });
  const comma = dataUrl.indexOf(",");
  const base64 = comma >= 0 ? dataUrl.slice(comma + 1) : "";
  if (!base64) {
    throw new Error("QR encode produced an empty image");
  }
  const binary = atob(base64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  return new Blob([bytes], { type: "image/png" });
}
