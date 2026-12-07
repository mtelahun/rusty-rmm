import { useEffect, useState } from "preact/hooks";
import type { AuditEntry, Environment } from "./gen/valancermm/operator/v1/operator_pb";
import { all, api, message, needsLogin, when } from "./api";

/** Audit entries, newest first; remount (via `key`) when `environmentId` changes. */
export function AuditLog({ environmentId, onSessionEnded }: { environmentId?: string; onSessionEnded: () => void }) {
  const [entries, setEntries] = useState<AuditEntry[] | undefined>(undefined);
  const [next, setNext] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");

  const load = (pageToken: string) => {
    setLoading(true);
    api
      .listAuditLog({ environmentId, pageToken })
      .then((r) => {
        setEntries((prev) => [...(prev ?? []), ...r.entries]);
        setNext(r.nextPageToken);
        setError("");
      })
      .catch((e) => {
        if (needsLogin(e)) onSessionEnded();
        else {
          setEntries((prev) => prev ?? []);
          setError(message(e));
        }
      })
      .finally(() => setLoading(false));
  };
  useEffect(() => load(""), []);

  return (
    <>
      {error && <p class="error" role="alert">{error}</p>}
      {entries === undefined ? (
        <p class="muted">Loading…</p>
      ) : entries.length === 0 ? (
        !error && <p class="muted">No audit entries yet.</p>
      ) : (
        <div class="scroll">
          <table>
            <thead>
              <tr>
                <th>Time</th>
                <th>Actor</th>
                <th>Action</th>
                <th>Target</th>
                <th>Detail</th>
              </tr>
            </thead>
            <tbody>
              {entries.map((e) => (
                <tr key={e.id}>
                  <td>{when(e.at)}</td>
                  <td>{e.actor}</td>
                  <td>{e.action}</td>
                  <td>{e.targetName || "—"}</td>
                  <td class="detail">{e.detail}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {next && (
        <p>
          <button disabled={loading} onClick={() => load(next)}>
            Load more
          </button>
        </p>
      )}
    </>
  );
}

export function Audit({ onSessionEnded }: { onSessionEnded: () => void }) {
  const [environments, setEnvironments] = useState<Environment[]>([]);
  const [environmentId, setEnvironmentId] = useState("");
  const [error, setError] = useState("");

  useEffect(() => {
    all(async (pageToken) => {
      const r = await api.listEnvironments({ pageToken });
      return { items: r.environments, next: r.nextPageToken };
    })
      .then(setEnvironments)
      .catch((e) => {
        if (needsLogin(e)) onSessionEnded();
        else setError(message(e));
      });
  }, []);

  return (
    <main>
      <div class="toolbar">
        <h2>Audit</h2>
        <label>
          Environment{" "}
          <select value={environmentId} onChange={(e) => setEnvironmentId(e.currentTarget.value)}>
            <option value="">All Environments</option>
            {environments.map((env) => (
              <option key={env.id} value={env.id}>
                {env.name}
              </option>
            ))}
          </select>
        </label>
      </div>
      {error && <p class="error" role="alert">{error}</p>}
      <AuditLog key={environmentId} environmentId={environmentId || undefined} onSessionEnded={onSessionEnded} />
    </main>
  );
}
