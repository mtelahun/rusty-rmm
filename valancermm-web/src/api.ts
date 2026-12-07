// The Operator API over grpc-web. The Server serves this page, so calls are same-origin and the
// session cookie (HttpOnly, set by Login) rides along automatically.
import { Code, ConnectError, createClient } from "@connectrpc/connect";
import { createGrpcWebTransport } from "@connectrpc/connect-web";
import { timestampDate, type Timestamp } from "@bufbuild/protobuf/wkt";
import { ComplianceState, OperatorService, ScheduledRunState, type UpdatePolicyStatus, type WindowKey, type WindowRollup } from "./gen/valancermm/operator/v1/operator_pb";

export const api = createClient(
  OperatorService,
  createGrpcWebTransport({ baseUrl: window.location.origin }),
);

/** True when the call failed because there is no valid session. */
export function needsLogin(err: unknown): boolean {
  return ConnectError.from(err).code === Code.Unauthenticated;
}

export function message(err: unknown): string {
  return ConnectError.from(err).rawMessage;
}

export function when(ts: Timestamp | undefined): string {
  if (!ts) return "never";
  return timestampDate(ts).toLocaleString();
}

/** "Tue 02:00" for a window key. */
const windowLabel = (k: WindowKey | undefined) => {
  if (!k) return "";
  const [y, m, d] = k.localDate.split("-").map(Number);
  return `${new Date(y, m - 1, d).toLocaleDateString("en-US", { weekday: "short" })} ${k.startTime}`;
};

/** The Update policy status as lines: the next window, the last closed rollup, the one in progress. */
export function policyStatusLines(st: UpdatePolicyStatus): string[] {
  const extras = (r: WindowRollup) => (r.interrupted ? `, ${r.interrupted} interrupted` : "") + (r.missedBusy ? `, ${r.missedBusy} missed (busy)` : "");
  const done = (r: WindowRollup) => `${windowLabel(r.key)} window: ${r.succeeded} succeeded, ${r.missed} missed, ${r.failed} failed${extras(r)}`;
  const r = st.inProgress;
  return [
    !st.enabled ? "Update policy is off" : st.nextWindow ? `Next window: ${windowLabel(st.nextWindow)}` : "No upcoming window",
    st.lastClosed ? done(st.lastClosed) : "No window closed yet",
    ...(r ? [`${windowLabel(r.key)} window (in progress): ${r.succeeded} succeeded, ${r.failed} failed, ${r.inProgress} in progress${extras(r)}`] : []),
  ];
}

export const COMPLIANCE_LABELS: [ComplianceState, string][] = [
  [ComplianceState.COMPLIANT, "Compliant"],
  [ComplianceState.BEHIND, "Behind"],
  [ComplianceState.UNKNOWN, "Unknown"],
];

export const SCHEDULED_RUN_LABELS: [ScheduledRunState, string][] = [
  [ScheduledRunState.PENDING, "Pending"],
  [ScheduledRunState.MISSED, "Missed"],
  [ScheduledRunState.MISSED_BUSY, "Missed (busy)"],
];

/** Every page of a paged list call. */
export async function all<T>(
  page: (token: string) => Promise<{ items: T[]; next: string }>,
): Promise<T[]> {
  const out: T[] = [];
  let token = "";
  do {
    const r = await page(token);
    out.push(...r.items);
    token = r.next;
  } while (token);
  return out;
}

// Whole minutes from 5 to 43200 (the API's range), or undefined when the text isn't one.
export function thresholdMinutes(text: string): number | undefined {
  const n = Number(text);
  return /^\d+$/.test(text.trim()) && n >= 5 && n <= 43200 ? n : undefined;
}

export const THRESHOLD_ERROR = "The offline threshold must be a whole number of minutes from 5 to 43200.";

// A resource Alert threshold: whole percent from 50 to 99, or 0 for off; undefined when the text isn't one.
export function thresholdPercent(text: string): number | undefined {
  const n = Number(text);
  return /^\d+$/.test(text.trim()) && (n === 0 || (n >= 50 && n <= 99)) ? n : undefined;
}

export const PERCENT_ERROR = "CPU, memory and disk thresholds must be whole percents from 50 to 99, or 0 for off.";

// Whole days from 1 to 3650 (the Update policy thresholds' range), or undefined when the text isn't one.
export function policyDays(text: string): number | undefined {
  const n = Number(text);
  return /^\d+$/.test(text.trim()) && n >= 1 && n <= 3650 ? n : undefined;
}

export const POLICY_DAYS_ERROR = "Each threshold must be a whole number from 1 to 3650.";
