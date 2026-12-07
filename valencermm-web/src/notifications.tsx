import { useEffect, useState } from "preact/hooks";
import type { Duration } from "@bufbuild/protobuf/wkt";
import { NotificationKind, type Notification } from "./gen/valencermm/operator/v1/operator_pb";
import { api, message, needsLogin, when } from "./api";

const KIND_LABELS: Record<number, string> = {
  [NotificationKind.WENT_OFFLINE]: "Went offline",
  [NotificationKind.BACK_ONLINE]: "Back online",
  [NotificationKind.WENT_BEHIND]: "Went behind",
  [NotificationKind.NO_LONGER_BEHIND]: "No longer behind",
  [NotificationKind.NOT_BACK_AFTER_REBOOT]: "Not back after reboot",
  [NotificationKind.BACK_AFTER_REBOOT]: "Back after reboot",
  [NotificationKind.BACK_WITHOUT_REBOOTING]: "Back without rebooting",
  [NotificationKind.HIGH_CPU]: "High CPU",
  [NotificationKind.CPU_BACK_TO_NORMAL]: "CPU back to normal",
  [NotificationKind.HIGH_MEMORY]: "High memory",
  [NotificationKind.MEMORY_BACK_TO_NORMAL]: "Memory back to normal",
  [NotificationKind.DISK_ALMOST_FULL]: "Disk almost full",
  [NotificationKind.DISK_BACK_TO_NORMAL]: "Disk back to normal",
  [NotificationKind.SERVICE_DOWN]: "Service down",
  [NotificationKind.SERVICE_BACK_UP]: "Service back up",
};

function duration(d: Duration): string {
  const minutes = Math.floor(Number(d.seconds) / 60);
  return minutes < 60 ? `${minutes} min` : `${Math.floor(minutes / 60)} h ${minutes % 60} min`;
}

export function Notifications({ onSessionEnded, onChanged }: { onSessionEnded: () => void; onChanged: () => void }) {
  const [items, setItems] = useState<Notification[] | undefined>(undefined);
  const [next, setNext] = useState("");
  const [error, setError] = useState("");

  const failed = (e: unknown) => {
    if (needsLogin(e)) onSessionEnded();
    else setError(message(e));
  };

  const load = (pageToken: string) =>
    api
      .listNotifications({ pageToken })
      .then((r) => {
        setItems((old) => (pageToken ? [...(old ?? []), ...r.notifications] : r.notifications));
        setNext(r.nextPageToken);
        setError("");
      })
      .catch(failed);

  useEffect(() => {
    void load("");
  }, []);

  const mark = (call: () => Promise<unknown>) => {
    void call()
      .then(() => {
        onChanged();
        return load("");
      })
      .catch(failed);
  };

  return (
    <main>
      <div class="toolbar">
        <h2>Notifications</h2>
        <button onClick={() => {
            mark(() => api.markAllNotificationsRead({}));
          }}>Mark all read</button>
      </div>
      {error && <p class="error" role="alert">{error}</p>}
      {items === undefined ? (
        <p class="muted">Loading…</p>
      ) : items.length === 0 ? (
        <p class="muted">No Notifications.</p>
      ) : (
        <div class="scroll">
        <table>
          <thead>
            <tr>
              <th>Kind</th>
              <th>Hostname</th>
              <th>When</th>
              <th>Details</th>
              <th></th>
            </tr>
          </thead>
          <tbody>
            {items.map((n) => (
              <tr key={n.id} class={n.readAt ? undefined : "unread"}>
                <td>{KIND_LABELS[n.kind]}</td>
                <td>{n.hostname}</td>
                <td>
                  {n.kind === NotificationKind.NOT_BACK_AFTER_REBOOT ||
                  n.kind === NotificationKind.BACK_AFTER_REBOOT ||
                  n.kind === NotificationKind.BACK_WITHOUT_REBOOTING
                    ? `Update Install finished ${when(n.lastSeenAt)}`
                    : n.detail
                      ? when(n.lastSeenAt)
                      : `Last seen ${when(n.lastSeenAt)}`}
                </td>
                <td>{n.detail || (n.offlineDuration ? `Offline for ${duration(n.offlineDuration)}` : "")}</td>
                <td>
                  {!n.readAt && (
                    <>
                      <span class="badge">Unread</span>{" "}
                      <button onClick={() => {
                          mark(() => api.markNotificationRead({ id: n.id }));
                        }}>Mark read</button>
                    </>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
        </div>
      )}
      {next && <button onClick={() => void load(next)}>Load more</button>}
    </main>
  );
}
