import { render } from "preact";
import { useEffect, useState } from "preact/hooks";
import { ComplianceState, type Endpoint, type Environment } from "./gen/valencermm/operator/v1/operator_pb";
import { all, api, COMPLIANCE_LABELS, message, needsLogin, when } from "./api";
import { Environments, Operators } from "./admin";
import { Audit } from "./audit";
import { AlertBell, AlertsOverview } from "./alerts";
import { EndpointDetail } from "./detail";
import { Notifications } from "./notifications";
import { Software } from "./software";
import "./style.css";

function App() {
  // undefined = still checking whether the cookie session is valid.
  const [loggedIn, setLoggedIn] = useState<boolean | undefined>(undefined);
  const [isAdmin, setIsAdmin] = useState(false);
  // A non-Admin who belongs to no Environment can't do anything yet.
  const [noAccess, setNoAccess] = useState(false);
  const [hash, setHash] = useState(location.hash);
  const [alertCount, setAlertCount] = useState(0);
  const [notificationCount, setNotificationCount] = useState("0");

  useEffect(() => {
    const onHash = () => {
      setHash(location.hash);
    };
    addEventListener("hashchange", onHash);
    return () => {
      removeEventListener("hashchange", onHash);
    };
  }, []);

  const check = () => {
    api
      .whoAmI({})
      .then(async (me) => {
        const r = await api.listEnvironments({ pageSize: 1 });
        setIsAdmin(me.isAdmin);
        setNoAccess(!me.isAdmin && r.environments.length === 0);
        setLoggedIn(true);
      })
      .catch((e) => setLoggedIn(needsLogin(e) ? false : true));
  };
  useEffect(check, []);

  const refreshAlertCount = () => {
    api
      .countUnhandledAlerts({})
      .then((r) => setAlertCount(r.count))
      .catch((e) => {
        if (needsLogin(e)) setLoggedIn(false);
      });
  };
  const refreshNotificationCount = () => {
    api
      .listNotifications({ pageSize: 100 })
      .then((r) => {
        const unread = r.notifications.filter((n) => !n.readAt).length;
        setNotificationCount(r.notifications.length === 100 && r.nextPageToken ? "99+" : String(unread));
      })
      .catch((e) => {
        if (needsLogin(e)) setLoggedIn(false);
      });
  };
  useEffect(() => {
    if (!loggedIn) return;
    refreshAlertCount();
    refreshNotificationCount();
    const timer = setInterval(() => {
      refreshAlertCount();
      refreshNotificationCount();
    }, 60_000);
    return () => {
      clearInterval(timer);
    };
  }, [loggedIn]);

  if (loggedIn === undefined) return <p class="muted">Loading…</p>;
  if (!loggedIn) return <Login onDone={check} />;
  const [, detailId, detailTab] = /^#\/endpoints\/([^/]+)(?:\/([a-z]+))?$/.exec(hash) ?? [];
  const envRoute = /^#\/environments(?:\/([^/]+)(?:\/([a-z]+))?)?$/.exec(hash);
  const operatorsRoute = /^#\/operators(?:\/([a-z]+))?$/.exec(hash);
  const endSession = () => {
    setLoggedIn(false);
  };
  const nav = (href: string, label: string, active: boolean) => (
    <a href={href} aria-current={active ? "page" : undefined}>
      {label}
    </a>
  );
  return (
    <>
      <header>
        <nav>
          <strong>ValenceRMM</strong>
          {nav("#", "Endpoints", hash === "" || hash === "#" || detailId !== undefined)}
          {nav("#/environments", "Environments", envRoute !== null)}
          {nav("#/operators", "Operators", operatorsRoute !== null)}
          {nav("#/software", "Software", hash === "#/software")}
          {isAdmin && nav("#/audit", "Audit", hash === "#/audit")}
        </nav>
        <div class="header-actions">
          <AlertBell count={alertCount} notificationCount={notificationCount} />
          <button
            onClick={() => {
              void api.logout({}).catch(() => {}).finally(() => setLoggedIn(false));
            }}
          >
            Log out
          </button>
        </div>
      </header>
      {detailId ? (
        <EndpointDetail id={detailId} tab={detailTab} onSessionEnded={endSession} />
      ) : envRoute ? (
        <Environments isAdmin={isAdmin} selected={envRoute[1] ?? ""} tab={envRoute[2]} onSessionEnded={endSession} />
      ) : hash === "#/alerts" ? (
        <AlertsOverview onSessionEnded={endSession} onChanged={refreshAlertCount} />
      ) : hash === "#/notifications" ? (
        <Notifications onSessionEnded={endSession} onChanged={refreshNotificationCount} />
      ) : operatorsRoute ? (
        <Operators isAdmin={isAdmin} tab={operatorsRoute[1]} onSessionEnded={endSession} />
      ) : isAdmin && hash === "#/audit" ? (
        <Audit onSessionEnded={endSession} />
      ) : hash === "#/software" ? (
        <Software onSessionEnded={endSession} />
      ) : noAccess ? (
        <main>
          <p class="muted">You do not have access to any Environments. Ask an Administrator to add you.</p>
        </main>
      ) : (
        <Endpoints onSessionEnded={endSession} />
      )}
    </>
  );
}

function Login({ onDone }: { onDone: () => void }) {
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  async function submit(e: Event) {
    e.preventDefault();
    setBusy(true);
    setError("");
    try {
      // The response sets the HttpOnly session cookie; the token in the body is for the CLI.
      await api.login({ username, password });
      onDone();
    } catch (err) {
      setError(message(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <form class="login" onSubmit={(e) => { void submit(e); }}>
      <h1>ValenceRMM</h1>
      <label>
        Username
        <input autocomplete="username" value={username} onInput={(e) => setUsername(e.currentTarget.value)} required />
      </label>
      <label>
        Password
        <input type="password" autocomplete="current-password" value={password} onInput={(e) => setPassword(e.currentTarget.value)} required />
      </label>
      {error && <p class="error" role="alert">{error}</p>}
      <button type="submit" disabled={busy}>{busy ? "Logging in…" : "Log in"}</button>
    </form>
  );
}

function Endpoints({ onSessionEnded }: { onSessionEnded: () => void }) {
  const [environments, setEnvironments] = useState<Environment[]>([]);
  const [environmentId, setEnvironmentId] = useState("");
  const [compliance, setCompliance] = useState<ComplianceState | "">("");
  const [hostname, setHostname] = useState("");
  const [online, setOnline] = useState("");
  const [osFamily, setOsFamily] = useState("");
  const [tag, setTag] = useState("");
  const [endpoints, setEndpoints] = useState<Endpoint[] | undefined>(undefined);
  const [error, setError] = useState("");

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

  useEffect(() => {
    let stale = false; // A response for earlier filters must not overwrite a newer one.
    const load = () => {
      void all(async (pageToken) => {
        const r = await api.listEndpoints({
          environmentId: environmentId || undefined,
          hostnameContains: hostname || undefined,
          online: online === "" ? undefined : online === "true",
          osFamily: osFamily || undefined,
          tag: tag.trim() || undefined,
          pageToken,
        });
        return { items: r.endpoints, next: r.nextPageToken };
      })
        .then((list) => {
          if (stale) return;
          setEndpoints(list);
          setError("");
        })
        .catch((e) => {
          if (!stale) failed(e);
        });
    };
    load();
    const timer = setInterval(load, 30_000); // Online status changes; refresh like the charts will.
    return () => {
      stale = true;
      clearInterval(timer);
    };
  }, [environmentId, hostname, online, osFamily, tag]);

  const filtered = environmentId !== "" || compliance !== "" || hostname !== "" || online !== "" || osFamily !== "" || tag.trim() !== "";

  const shown = endpoints?.filter((e) => compliance === "" || e.compliance?.state === compliance);
  const envName = (id: string) => environments.find((e) => e.id === id)?.name ?? "";

  return (
    <main>
      <div class="toolbar">
        <h2>Endpoints</h2>
        <label>
          Environment{" "}
          <select value={environmentId} onChange={(e) => setEnvironmentId(e.currentTarget.value)}>
            <option value="">All</option>
            {environments.map((e) => (
              <option key={e.id} value={e.id}>
                {e.name}
              </option>
            ))}
          </select>
        </label>
        <label>
          Compliance{" "}
          <select value={compliance} onChange={(e) => setCompliance(e.currentTarget.value === "" ? "" : Number(e.currentTarget.value))}>
            <option value="">All</option>
            {COMPLIANCE_LABELS.map(([state, label]) => (
              <option key={state} value={state}>
                {label}
              </option>
            ))}
          </select>
        </label>
        <label>
          Hostname{" "}
          <input type="search" value={hostname} onChange={(e) => setHostname(e.currentTarget.value)} />
        </label>
        <label>
          Status{" "}
          <select value={online} onChange={(e) => setOnline(e.currentTarget.value)}>
            <option value="">All</option>
            <option value="true">Online</option>
            <option value="false">Offline</option>
          </select>
        </label>
        <label>
          OS{" "}
          <select value={osFamily} onChange={(e) => setOsFamily(e.currentTarget.value)}>
            <option value="">All</option>
            <option value="linux">Linux</option>
            <option value="windows">Windows</option>
            <option value="macos">macOS</option>
          </select>
        </label>
        <label>
          Tag{" "}
          <input type="search" value={tag} onChange={(e) => setTag(e.currentTarget.value)} />
        </label>
      </div>
      {error && <p class="error" role="alert">{error}</p>}
      {endpoints === undefined ? (
        <p class="muted">Loading…</p>
      ) : endpoints.length === 0 && !filtered ? (
        <p class="muted">No Endpoints yet. Create a Pairing Token and install the Agent on a machine.</p>
      ) : shown?.length === 0 ? (
        <p class="muted">No Endpoints match the filter.</p>
      ) : (
        <div class="scroll">
          <table class="endpoints">
            <thead>
              <tr>
                <th>Status</th>
                <th>Hostname</th>
                <th>Environment</th>
                <th>OS</th>
                <th>Compliance</th>
                <th>Last seen</th>
              </tr>
            </thead>
            <tbody>
              {shown?.map((e) => (
                <tr key={e.id}>
                  <td>
                    <span class={e.revoked ? "badge revoked" : e.online ? "badge online" : "badge offline"}>
                      {e.revoked ? "Revoked" : e.online ? "Online" : "Offline"}
                    </span>
                  </td>
                  <td>
                    <a href={`#/endpoints/${e.id}`}>{e.hostname || <span class="muted">(not reported yet)</span>}</a>
                  </td>
                  <td>{envName(e.environmentId)}</td>
                  <td>{e.inventory?.os?.name ?? ""}</td>
                  <td>{COMPLIANCE_LABELS.find(([state]) => state === e.compliance?.state)?.[1] ?? "–"}</td>
                  <td>{e.online ? "now" : when(e.lastSeenAt)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </main>
  );
}

const root = document.getElementById("app");
if (root) render(<App />, root);
