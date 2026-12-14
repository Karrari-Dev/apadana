export async function copyTextToClipboard(text: string): Promise<void> {
  if (!text) {
    throw new Error("Nothing to copy");
  }

  if (typeof navigator !== "undefined" && window.isSecureContext && typeof navigator.clipboard?.writeText === "function") {
    try {
      await navigator.clipboard.writeText(text);
      return;
    } catch {
    }
  }

  if (typeof document === "undefined") {
    throw new Error("Copy is not available");
  }

  if (!legacyCopy(text)) {
    throw new Error("Copy command was rejected");
  }
}

function copyHost(): HTMLElement {
  return (
    document.querySelector<HTMLElement>('[role="dialog"][data-state="open"]') ?? document.body
  );
}

function legacyCopy(text: string): boolean {
  let copied = false;
  const onCopy = (event: ClipboardEvent) => {
    event.clipboardData?.setData("text/plain", text);
    event.preventDefault();
    copied = true;
  };

  document.addEventListener("copy", onCopy);
  const host = copyHost();
  const textarea = document.createElement("textarea");
  textarea.value = text;
  textarea.setAttribute("readonly", "");
  textarea.setAttribute("aria-hidden", "true");
  textarea.style.cssText =
    "position:fixed;top:0;left:0;width:1px;height:1px;padding:0;border:0;outline:none;opacity:0;z-index:2147483647";
  host.appendChild(textarea);
  try {
    textarea.focus({ preventScroll: true });
    textarea.select();
    textarea.setSelectionRange(0, text.length);
    copied = document.execCommand("copy") || copied;
  } finally {
    textarea.remove();
    document.removeEventListener("copy", onCopy);
  }
  return copied;
}
