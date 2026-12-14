import { ApiError, apiText } from "@/lib/api/client";
export const BULK_PROGRESS_CHUNK = 25;

export const BULK_ACTION_JOB_POLL_MS = 1500;

export const BULK_POOL_EXHAUSTED = "address pool exhausted";

const bulkKeys: Record<string, string> = {
  "user not found": "errors.notFound",
  "user operation conflicts": "errors.userConflict",
  "requested user policy is not implemented": "errors.userPolicyUnsupported",
  "reseller limit reached": "errors.resellerLimit",
  [BULK_POOL_EXHAUSTED]: "errors.poolExhausted",
  "role is not permitted": "errors.forbidden",
  "authentication required": "errors.unauthorized",
  "user storage failed": "errors.userStorageFailed",
  "not acknowledged": "errors.notAcknowledged",
  "Panel accounts removed; retained VPN cleanup queued": "users.toasts.cleanupQueued",
};

export function bulkText(message: string): string {
  const key = bulkKeys[message.trim()];
  if (key) return apiText(key);
  const disabled = /^(.+): expiry (extended|updated) but account stays disabled \(data limit exceeded\)$/.exec(message.trim());
  if (disabled) return apiText("users.toasts.expiryStillDisabled", { name: disabled[1] });
  return apiText("errors.unknown");
}

export function bulkCreatePoolExhausted(errors: { message: string }[] | undefined): boolean {
  return (errors ?? []).some((item) => item.message === BULK_POOL_EXHAUSTED);
}

export const BULK_CREATE_MAX = 500;
export const BULK_SELECTED_MAX = 200;

export function bulkSelectedLimitMessage(max = BULK_SELECTED_MAX): string {
  return `Select at most ${max} users in the table. For larger groups use Bulk → Modify users and pick a target group (e.g. All expired).`;
}

export type BulkProgressState = {
  done: number;
  total: number;
  label: string;
  indeterminate?: boolean;
};

export function bulkProgressPercent(progress: BulkProgressState): number {
  if (progress.total <= 0) return 0;
  return Math.min(100, Math.round((progress.done / progress.total) * 100));
}

export function chunkIndices(total: number, chunkSize: number): { start: number; count: number }[] {
  const chunks: { start: number; count: number }[] = [];
  for (let offset = 0; offset < total; offset += chunkSize) {
    chunks.push({ start: offset, count: Math.min(chunkSize, total - offset) });
  }
  return chunks;
}

export function chunkArray<T>(items: T[], chunkSize: number): T[][] {
  const chunks: T[][] = [];
  for (let i = 0; i < items.length; i += chunkSize) {
    chunks.push(items.slice(i, i + chunkSize));
  }
  return chunks;
}

export type BulkActionAggregate = {
  processed: number;
  failed: number;
  errorMessages: string[];
  warnings: string[];
};

export type BulkActionJobStatus = {
  status: string;
  target_count: number;
  processed_count: number;
  failed_count: number;
  errors?: { message: string }[];
  warnings?: string[];
};

export function bulkJobAccountedFailed(status: BulkActionJobStatus): number {
  const leftover = Math.max(
    0,
    status.target_count - status.processed_count - status.failed_count,
  );
  return status.failed_count + leftover;
}

function isLostBulkJob(error: unknown): boolean {
  if (typeof error !== "object" || error === null) return false;
  const status = "status" in error ? (error as { status?: unknown }).status : undefined;
  if (status === 404) return true;
  const message = "message" in error ? String((error as { message?: unknown }).message) : "";
  return /job not found/i.test(message);
}

export async function waitForBulkActionJob(
  jobId: string,
  total: number,
  label: string,
  getJobStatus: (id: string) => Promise<BulkActionJobStatus>,
  onProgress: (progress: BulkProgressState) => void,
): Promise<BulkActionJobStatus> {
  const startedAt = Date.now();
  const maxWaitMs = 20 * 60 * 1000;

  while (true) {
    if (Date.now() - startedAt > maxWaitMs) {
      throw new ApiError(apiText("users.toasts.bulkTooLong"), 0, "bulk timeout");
    }
    let status: BulkActionJobStatus;
    try {
      status = await getJobStatus(jobId);
    } catch (error) {
      if (isLostBulkJob(error)) {
        throw new ApiError(apiText("users.toasts.bulkLost"), 0, "bulk lost");
      }
      throw error;
    }
    if (status.status === "missing") {
      throw new ApiError(apiText("users.toasts.bulkLost"), 0, "bulk lost");
    }
    const done = Math.min(status.processed_count + status.failed_count, total);
    onProgress({ done, total, label });
    if (status.status === "completed" || status.status === "failed") {
      onProgress({
        done: Math.min(status.processed_count + status.failed_count, total),
        total,
        label,
      });
      return status;
    }
    await new Promise((resolve) => setTimeout(resolve, BULK_ACTION_JOB_POLL_MS));
  }
}

export async function runBulkActionChunks(
  userIds: number[],
  chunkSize: number,
  label: string,
  startChunk: (ids: number[]) => Promise<{ job_id: string; target_count: number }>,
  getJobStatus: (jobId: string) => Promise<BulkActionJobStatus>,
  onProgress: (progress: BulkProgressState) => void,
): Promise<BulkActionAggregate> {
  const total = userIds.length;
  const chunks = chunkArray(userIds, chunkSize);
  let processed = 0;
  let failed = 0;
  const errorMessages: string[] = [];
  const warnings: string[] = [];
  let done = 0;

  onProgress({ done: 0, total, label });

  for (const chunk of chunks) {
    const started = await startChunk(chunk);
    const final = await waitForBulkActionJob(
      started.job_id,
      started.target_count,
      label,
      getJobStatus,
      (chunkProgress) => {
        onProgress({
          done: done + chunkProgress.done,
          total,
          label,
        });
      },
    );
    processed += final.processed_count;
    failed += bulkJobAccountedFailed(final);
    for (const err of final.errors ?? []) {
      if (errorMessages.length < 8) errorMessages.push(bulkText(err.message));
    }
    for (const warn of final.warnings ?? []) {
      if (!warnings.includes(bulkText(warn))) warnings.push(bulkText(warn));
    }
    done += chunk.length;
    onProgress({ done, total, label });
  }

  return { processed, failed, errorMessages, warnings };
}

export type BulkCreateAggregate = {
  created: number;
  skipped: number;
  errorMessages: string[];
};

export async function runBulkCreateChunks(
  total: number,
  chunkSize: number,
  label: string,
  runChunk: (start: number, count: number) => Promise<{ created: number; skipped: number; errors?: { message: string }[] }>,
  rangeStart: number,
  onProgress: (progress: BulkProgressState) => void,
): Promise<BulkCreateAggregate> {
  const slices = chunkIndices(total, chunkSize);
  let created = 0;
  let skipped = 0;
  const errorMessages: string[] = [];
  let done = 0;

  onProgress({ done: 0, total, label });

  for (const slice of slices) {
    const start = rangeStart + slice.start;
    const result = await runChunk(start, slice.count);
    created += result.created;
    skipped += result.skipped;
    for (const err of result.errors ?? []) {
      if (errorMessages.length < 8) errorMessages.push(bulkText(err.message));
    }
    done += slice.count;
    onProgress({ done, total, label });
  }

  return { created, skipped, errorMessages };
}

export async function runBulkCreateListChunks(
  usernames: string[],
  chunkSize: number,
  label: string,
  runChunk: (names: string[]) => Promise<{ created: number; skipped: number; errors?: { message: string }[] }>,
  onProgress: (progress: BulkProgressState) => void,
): Promise<BulkCreateAggregate> {
  const total = usernames.length;
  const chunks = chunkArray(usernames, chunkSize);
  let created = 0;
  let skipped = 0;
  const errorMessages: string[] = [];
  let done = 0;

  onProgress({ done: 0, total, label });

  for (const chunk of chunks) {
    const result = await runChunk(chunk);
    created += result.created;
    skipped += result.skipped;
    for (const err of result.errors ?? []) {
      if (errorMessages.length < 8) errorMessages.push(bulkText(err.message));
    }
    done += chunk.length;
    onProgress({ done, total, label });
  }

  return { created, skipped, errorMessages };
}
