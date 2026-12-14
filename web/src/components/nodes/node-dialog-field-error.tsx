export function nodeDialogFieldErrorProps(id: string, message?: string, hintId?: string) {
  return {
    "aria-invalid": message ? true : undefined,
    "aria-describedby": [hintId, message ? id + "-error" : undefined].filter(Boolean).join(" ") || undefined,
  };
}

export function NodeDialogFieldError({ id, message }: { id: string; message?: string }) {
  if (!message) return null;
  return <p id={id + "-error"} className="text-xs text-destructive">{message}</p>;
}
