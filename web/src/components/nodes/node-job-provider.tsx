"use client";

import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from "react";
import { toast } from "sonner";
import { ApiError } from "@/lib/api/client";
import { nodesApi } from "@/lib/api/endpoints";
import { useAdminSession } from "@/components/providers/admin-session-provider";
import { useI18n } from "@/components/providers/i18n-provider";
import { canProvisionNodes } from "@/lib/permissions";
import type { NodeJobKind, NodeJobStatus, NodeJobSummary, NodeProvisionStatus } from "@/types/api";
import { NodeJobBanner } from "@/components/nodes/node-job-banner";
import { NodeJobLogDialog } from "@/components/nodes/node-job-log-dialog";

const STUCK_MS = 45_000;
const DONE_HOLD_MS = 12_000;

type NodeJobsContextValue = {
  jobs: NodeJobSummary[];
  logJobId: string | null;
  openLog: (jobId: string) => void;
  closeLog: () => void;
  cancelJob: (jobId: string) => Promise<void>;
  watchJob: () => void;
  openBusyJob: (opts?: { nodeId?: number; preferKind?: NodeJobKind }) => Promise<boolean>;
  dismissJob: (jobId: string) => void;
  isStuck: (job: NodeJobSummary) => boolean;
};

const NodeJobsContext = createContext<NodeJobsContextValue | null>(null);

function jobToastKey(kind: string, status: NodeJobStatus): string {
  if (status === "success") {
    if (kind === "decommission") return "nodes.jobs.toastRemoved";
    if (kind === "reconnect") return "nodes.jobs.toastReconnected";
    if (kind === "update_agent") return "nodes.jobs.toastUpdated";
    return "nodes.jobs.toastInstalled";
  }
  if (status === "cancelled") return "nodes.jobs.toastCancelled";
  return "nodes.jobs.toastFailed";
}

function toSummary(status: NodeProvisionStatus): NodeJobSummary {
  return {
    job_id: status.job_id,
    node_id: status.node_id,
    kind: status.kind ?? "provision",
    status: status.status,
    error: status.error,
    last_line: status.log.trim().split("\n").filter(Boolean).at(-1) ?? "",
    created_at: status.created_at,
    updated_at: status.updated_at,
  };
}

export function NodeJobsProvider({ children }: { children: ReactNode }) {
  const { t } = useI18n();
  const session = useAdminSession();
  const canProvision = canProvisionNodes(session?.permissions);
  const [running, setRunning] = useState<NodeJobSummary[]>([]);
  const [finished, setFinished] = useState<NodeJobSummary[]>([]);
  const [logJobId, setLogJobId] = useState<string | null>(null);
  const prevIdsRef = useRef<Set<string>>(new Set());
  const toastIdsRef = useRef<Set<string>>(new Set());

  const holdTimersRef = useRef<Map<string, number>>(new Map());
  const refreshGenRef = useRef(0);

  const holdFinished = useCallback((summary: NodeJobSummary) => {
    setFinished((current) => [...current.filter((j) => j.job_id !== summary.job_id), summary]);
    const previous = holdTimersRef.current.get(summary.job_id);
    if (previous != null) window.clearTimeout(previous);
    const timer = window.setTimeout(() => {
      holdTimersRef.current.delete(summary.job_id);
      setFinished((current) => current.filter((j) => j.job_id !== summary.job_id));
    }, DONE_HOLD_MS);
    holdTimersRef.current.set(summary.job_id, timer);
  }, []);

  useEffect(() => {
    const timers = holdTimersRef.current;
    return () => {
      for (const timer of timers.values()) window.clearTimeout(timer);
      timers.clear();
    };
  }, []);

  const refresh = useCallback(async () => {
    if (!canProvision) return;
    const gen = ++refreshGenRef.current;
    let next: NodeJobSummary[];
    try {
      next = await nodesApi.listProvisionJobs();
    } catch {
      return;
    }
    if (gen !== refreshGenRef.current) return;
    const nextIds = new Set(next.map((job) => job.job_id));
    const gone = [...prevIdsRef.current].filter((id) => !nextIds.has(id));
    prevIdsRef.current = nextIds;
    setRunning(next);

    for (const id of gone) {
      if (toastIdsRef.current.has(id)) continue;
      try {
        const status = await nodesApi.provisionStatus(id);
        const summary = toSummary(status);
        toastIdsRef.current.add(id);
        const key = jobToastKey(summary.kind, summary.status);
        if (summary.status === "success") toast.success(t(key));
        else if (summary.status === "cancelled") toast.message(t(key));
        else toast.error(t(key));
        holdFinished(summary);
      } catch {
      }
    }
  }, [canProvision, t, holdFinished]);

  useEffect(() => {
    if (!canProvision) return;
    void refresh();
    const timer = window.setInterval(() => void refresh(), 2000);
    return () => window.clearInterval(timer);
  }, [canProvision, refresh]);

  const openLog = useCallback((jobId: string) => setLogJobId(jobId), []);
  const closeLog = useCallback(() => setLogJobId(null), []);
  const watchJob = useCallback(() => {
    void refresh();
  }, [refresh]);
  const dismissJob = useCallback((jobId: string) => {
    const timer = holdTimersRef.current.get(jobId);
    if (timer != null) {
      window.clearTimeout(timer);
      holdTimersRef.current.delete(jobId);
    }
    setFinished((current) => current.filter((j) => j.job_id !== jobId));
  }, []);

  const openBusyJob = useCallback(
    async (opts?: { nodeId?: number; preferKind?: NodeJobKind }) => {
      try {
        const live = await nodesApi.listProvisionJobs();
        const runningJobs = live.filter((job) => job.status === "running");
        const match =
          (opts?.preferKind
            ? runningJobs.find((job) => job.kind === opts.preferKind)
            : undefined) ??
          (opts?.nodeId != null
            ? runningJobs.find((job) => job.node_id === opts.nodeId)
            : undefined) ??
          runningJobs[0];
        if (!match) return false;
        setLogJobId(match.job_id);
        void refresh();
        return true;
      } catch {
        return false;
      }
    },
    [refresh],
  );

  const cancelJob = useCallback(
    async (jobId: string) => {
      try {
        const summary = await nodesApi.cancelProvisionJob(jobId);
        toast.message(t("nodes.jobs.toastCancelled"));
        toastIdsRef.current.add(jobId);
        holdFinished(summary);
        await refresh();
      } catch (err) {
        if (err instanceof ApiError && (err.status === 409 || err.status === 404)) {
          try {
            const status = await nodesApi.provisionStatus(jobId);
            const summary = toSummary(status);
            toastIdsRef.current.add(jobId);
            const key = jobToastKey(summary.kind, summary.status);
            if (summary.status === "success") toast.success(t(key));
            else if (summary.status === "cancelled") toast.message(t(key));
            else toast.error(t(key));
            holdFinished(summary);
            await refresh();
            return;
          } catch {
            if (err.status === 404) {
              toast.message(t("nodes.jobs.logMissing"));
              return;
            }
          }
        }
        toast.error(err instanceof ApiError ? err.message : t("nodes.jobs.cancelError"));
      }
    },
    [refresh, t, holdFinished],
  );

  const isStuck = useCallback((job: NodeJobSummary) => {
    if (job.status !== "running" || !job.updated_at) return false;
    const ts = Date.parse(job.updated_at);
    if (Number.isNaN(ts)) return false;
    return Date.now() - ts > STUCK_MS;
  }, []);

  const jobs = useMemo(() => {
    const byId = new Map<string, NodeJobSummary>();
    for (const job of running) byId.set(job.job_id, job);
    for (const job of finished) byId.set(job.job_id, job);
    return [...byId.values()];
  }, [running, finished]);

  const value = useMemo(
    () => ({
      jobs,
      logJobId,
      openLog,
      closeLog,
      cancelJob,
      watchJob,
      openBusyJob,
      dismissJob,
      isStuck,
    }),
    [jobs, logJobId, openLog, closeLog, cancelJob, watchJob, openBusyJob, dismissJob, isStuck],
  );

  return <NodeJobsContext.Provider value={value}>{children}</NodeJobsContext.Provider>;
}

export function NodeJobsChrome() {
  const { jobs, isStuck, openLog, cancelJob, dismissJob, logJobId, closeLog } = useNodeJobs();
  const session = useAdminSession();
  const canProvision = canProvisionNodes(session?.permissions);
  return (
    <>
      {canProvision ? (
        <NodeJobBanner
          jobs={jobs}
          isStuck={isStuck}
          onOpen={openLog}
          onCancel={(id) => void cancelJob(id)}
          onDismiss={dismissJob}
        />
      ) : null}
      <NodeJobLogDialog key={logJobId ?? "closed"} jobId={logJobId} onClose={closeLog} onCancel={cancelJob} />
    </>
  );
}

export function useNodeJobs(): NodeJobsContextValue {
  const ctx = useContext(NodeJobsContext);
  if (!ctx) {
    return {
      jobs: [],
      logJobId: null,
      openLog: () => undefined,
      closeLog: () => undefined,
      cancelJob: async () => undefined,
      watchJob: () => undefined,
      openBusyJob: async () => false,
      dismissJob: () => undefined,
      isStuck: () => false,
    };
  }
  return ctx;
}
