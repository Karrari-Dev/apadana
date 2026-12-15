import type { BulkUserCreateResult } from "@/types/api";

export function summarizeBulkCreate(result: BulkUserCreateResult) {
  const errors = result.errors ?? [];
  const isPending = (item: (typeof errors)[number]) =>
    item.user_id != null && Boolean(item.username);
  const pending = result.pending_users ?? errors.filter(isPending);
  const other = errors.filter((item) => !isPending(item));
  return { pending, other, made: result.created + pending.length };
}
