import { useEffect, useRef, useState } from "preact/hooks";
import type { Environment, InstalledSoftwareMatch, VersionCount } from "./gen/valencermm/operator/v1/operator_pb";
import { all, api, message, needsLogin } from "./api";

type Query = { name: string; version: string; environment: string };

export function Software({ onSessionEnded }: { onSessionEnded: () => void }) {
  const [environments, setEnvironments] = useState<Environment[]>([]);
  const [name, setName] = useState("");
  const [version, setVersion] = useState("");
  const [environmentId, setEnvironmentId] = useState("");
  const [hint, setHint] = useState("");
  const [query, setQuery] = useState<Query | undefined>(undefined);
  const [matches, setMatches] = useState<InstalledSoftwareMatch[] | undefined>(undefined);
  const [grouped, setGrouped] = useState(false);
  const [groupedResult, setGroupedResult] = useState(false);
  const [versions, setVersions] = useState<VersionCount[] | undefined>(undefined);
  const [next, setNext] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const latest = useRef(0);

  const failed = (e: unknown) => {
    if (needsLogin(e)) onSessionEnded();
    else setError(message(e));
  };

  useEffect(() => {
    all(async (pageToken) => {
      const r = await api.listEnvironments({ pageToken });
      return { items: r.environments, next: r.nextPageToken };
    })
      .then(setEnvironments)
      .catch(failed);
  }, []);

  const run = (q: Query, pageToken: string) => {
    const id = ++latest.current;
    setLoading(true);
    setError("");
    api
      .searchInstalledSoftware({ ...q, pageToken })
      .then((r) => {
        if (id !== latest.current) return;
        setMatches((prev) => [...(pageToken ? (prev ?? []) : []), ...r.matches]);
        setNext(r.nextPageToken);
      })
      .catch((e) => {
        if (id !== latest.current) return;
        if (!pageToken) setMatches(undefined);
        failed(e);
      })
      .finally(() => {
        if (id === latest.current) setLoading(false);
      });
  };

  const runGrouped = (q: Query) => {
    const id = ++latest.current;
    setLoading(true);
    setError("");
    api
      .groupInstalledSoftwareByVersion({ name: q.name, environment: q.environment })
      .then((r) => {
        if (id === latest.current) setVersions(r.versions);
      })
      .catch((e) => {
        if (id !== latest.current) return;
        setVersions(undefined);
        failed(e);
      })
      .finally(() => {
        if (id === latest.current) setLoading(false);
      });
  };

  const pick = (n: string, v: string) => {
    const q = { ...query!, name: n, version: v };
    setName(n);
    setVersion(v);
    setGrouped(false);
    setGroupedResult(false);
    setQuery(q);
    setVersions(undefined);
    setMatches(undefined);
    setNext("");
    run(q, "");
  };

  const submit = (e: Event) => {
    e.preventDefault();
    const trimmed = name.trim();
    if (!trimmed) {
      setHint("Enter a package name to search for.");
      return;
    }
    setHint("");
    const q = { name: trimmed, version: version.trim(), environment: environmentId };
    setQuery(q);
    setMatches(undefined);
    setVersions(undefined);
    setNext("");
    setGroupedResult(grouped);
    if (grouped) runGrouped(q);
    else run(q, "");
  };

  return (
    <main>
      <h2>Software</h2>
      <form class="inline" onSubmit={submit}>
        <label>
          Name
          <input
            value={name}
            onInput={(e) => setName(e.currentTarget.value)}
            aria-invalid={hint ? "true" : undefined}
            aria-describedby={hint ? "name-hint" : undefined}
          />
        </label>
        <label>
          Version
          <input value={version} onInput={(e) => setVersion(e.currentTarget.value)} />
        </label>
        <label>
          Environment
          <select value={environmentId} onChange={(e) => setEnvironmentId(e.currentTarget.value)}>
            <option value="">All Environments</option>
            {environments.map((env) => (
              <option key={env.id} value={env.id}>
                {env.name}
              </option>
            ))}
          </select>
        </label>
        <label class="check">
          <input
            type="checkbox"
            checked={grouped}
            onChange={(e) => setGrouped(e.currentTarget.checked)}
          />
          Group by version
        </label>
        <button type="submit" disabled={loading}>
          Search
        </button>
      </form>
      {hint && (
        <p class="error" id="name-hint">
          {hint}
        </p>
      )}
      {error && (
        <p class="error" role="alert">
          {error}
        </p>
      )}
      {!query ? (
        <p class="muted">Enter a package name to search installed software.</p>
      ) : groupedResult ? (
        versions === undefined ? (
          loading && <p class="muted">Loading…</p>
        ) : versions.length === 0 ? (
          <p class="muted">No installed software matches.</p>
        ) : (
          <div class="scroll">
            <table>
              <thead>
                <tr>
                  <th>Package</th>
                  <th>Version</th>
                  <th>Endpoints</th>
                </tr>
              </thead>
              <tbody>
                {versions.map((v) => (
                  <tr key={`${v.name}\0${v.version}`}>
                    <td>{v.name}</td>
                    <td>
                      <button type="button" onClick={() => pick(v.name, v.version)}>
                        {v.version}
                      </button>
                    </td>
                    <td>{v.endpointCount}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )
      ) : matches === undefined ? (
        loading && <p class="muted">Loading…</p>
      ) : matches.length === 0 ? (
        <p class="muted">No installed software matches.</p>
      ) : (
        <div class="scroll">
          <table>
            <thead>
              <tr>
                <th>Hostname</th>
                <th>Environment</th>
                <th>Package</th>
                <th>Version</th>
                <th>Publisher</th>
              </tr>
            </thead>
            <tbody>
              {matches.map((m, i) => (
                <tr key={i}>
                  <td>
                    <a href={`#/endpoints/${m.endpointId}`}>{m.hostname}</a>
                  </td>
                  <td>{m.environment}</td>
                  <td>{m.name}</td>
                  <td>{m.version}</td>
                  <td>{m.publisher ?? ""}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {query && matches !== undefined && next && (
        <button type="button" disabled={loading} onClick={() => run(query, next)}>
          {loading ? "Loading…" : "Load more"}
        </button>
      )}
    </main>
  );
}
