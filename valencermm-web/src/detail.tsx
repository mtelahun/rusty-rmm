import { Fragment } from "preact";
import { useEffect, useState } from "preact/hooks";
import { timestampDate, timestampFromDate, type Timestamp } from "@bufbuild/protobuf/wkt";
import { Interpreter, RebootPolicy, RebootRequired, ServiceStatus, UpdateResultStatus, UpdateSelection, type ProcessInfo, type Sample, type SoftwareItem } from "./gen/valencermm/common/v1/common_pb";
import { AgentUpdateStatus, BehindReason, CommandStatus, ComplianceState, ScheduledRunState, UpdateInstallRebootState, UpdateInstallStatus, type AgentRelease, type CommandRecord, type Endpoint, type Environment, type ScheduledWindow, type ListPendingUpdatesResponse, type UpdateInstallRecord } from "./gen/valencermm/operator/v1/operator_pb";
import { all, api, COMPLIANCE_LABELS, message, needsLogin, PERCENT_ERROR, SCHEDULED_RUN_LABELS, THRESHOLD_ERROR, thresholdMinutes, thresholdPercent, when } from "./api";

const RANGES: [number, string][] = [
  [3600, "1 hour"],
  [86400, "24 hours"],
  [7 * 86400, "7 days"],
  [30 * 86400, "30 days"],
];

export const INTERPRETERS: [Interpreter, string][] = [
  [Interpreter.SH, "sh"],
  [Interpreter.BASH, "bash"],
  [Interpreter.POWERSHELL, "PowerShell"],
  [Interpreter.CMD, "cmd"],
];

function bytes(n: number | bigint): string {
  let v = Number(n);
  for (const unit of ["B", "KB", "MB", "GB", "TB"]) {
    if (v < 1024 || unit === "TB") return `${v.toFixed(unit === "B" ? 0 : 1)} ${unit}`;
    v /= 1024;
  }
  return "";
}
const rate = (n: number) => `${bytes(n)}/s`;
const pct = (n: number) => `${n.toFixed(0)}%`;
const ms = (ts: Timestamp | undefined) => (ts ? timestampDate(ts).getTime() : 0);

const TABS: [string, string][] = [
  ["overview", "Overview"],
  ["inventory", "Inventory"],
  ["tags", "Tags"],
  ["patching", "Scheduled patching"],
  ["updates", "Updates"],
  ["alerts", "Alerts"],
  ["software", "Software"],
];

export function EndpointDetail({ id, tab = "overview", onSessionEnded }: { id: string; tab?: string; onSessionEnded: () => void }) {
  const [endpoint, setEndpoint] = useState<Endpoint | undefined>(undefined);
  const [error, setError] = useState("");

  const failed = (e: unknown) => {
    if (needsLogin(e)) onSessionEnded();
    else setError(message(e));
  };

  const load = () => {
    api
      .getEndpoint({ id })
      .then((ep) => {
        setEndpoint(ep);
        setError("");
      })
      .catch(failed);
  };

  useEffect(() => {
    load();
    const timer = setInterval(load, 30_000);
    return () => {
      clearInterval(timer);
    };
  }, [id]);

  const revoke = () => {
    if (!confirm("Revoke this Endpoint? Its Agent is disconnected and can't reconnect.")) return;
    api.revokeEndpoint({ id }).then(load).catch(failed);
  };
  const remove = () => {
    if (!confirm("Delete this Endpoint and its Samples and Inventory? Command history is kept.")) return;
    api
      .deleteEndpoint({ id })
      .then(() => {
        location.hash = "";
      })
      .catch(failed);
  };

  // An unknown tab (e.g. an old link) shows Overview.
  if (!TABS.some(([key]) => key === tab)) tab = "overview";

  if (!endpoint) {
    return (
      <main>
        <a href="#">← Endpoints</a>
        {error ? <p class="error" role="alert">{error}</p> : <p class="muted">Loading…</p>}
      </main>
    );
  }

  return (
    <main>
      <a href="#">← Endpoints</a>
      <div class="toolbar">
        <h2>
          {endpoint.hostname || "(hostname not reported yet)"}{" "}
          <span class={endpoint.revoked ? "badge revoked" : endpoint.online ? "badge online" : "badge offline"}>
            {endpoint.revoked ? "Revoked" : endpoint.online ? "Online" : "Offline"}
          </span>
        </h2>
        <div class="actions">
          {!endpoint.revoked && <button onClick={revoke}>Revoke</button>}
          <button class="danger" onClick={remove}>
            Delete
          </button>
        </div>
      </div>
      {error && <p class="error" role="alert">{error}</p>}
      <nav class="tabs" aria-label="Endpoint sections">
        {TABS.map(([key, label]) => (
          <a key={key} href={`#/endpoints/${id}/${key}`} aria-current={tab === key ? "page" : undefined}>
            {label}
          </a>
        ))}
      </nav>
      {tab === "inventory" ? (
        <Inventory endpoint={endpoint} />
      ) : tab === "tags" ? (
        <Tags endpoint={endpoint} setEndpoint={setEndpoint} failed={failed} />
      ) : tab === "patching" ? (
        <ScheduledPatching endpoint={endpoint} />
      ) : tab === "updates" ? (
        <Updates endpoint={endpoint} failed={failed} />
      ) : tab === "alerts" ? (
        <AlertSettings key={endpoint.id} endpoint={endpoint} saved={load} failed={failed} />
      ) : tab === "software" ? (
        <Software id={id} failed={failed} />
      ) : (
        <>
          <div class="columns">
            <Compliance endpoint={endpoint} />
            <Agent endpoint={endpoint} updated={load} failed={failed} />
          </div>
          <Charts id={id} failed={failed} />
          <Services endpoint={endpoint} />
          <Processes id={id} failed={failed} />
          <Commands endpoint={endpoint} failed={failed} />
        </>
      )}
    </main>
  );
}

function ago(ts: Timestamp): string {
  const s = Math.max(0, Math.floor((Date.now() - ms(ts)) / 1000));
  const [n, unit] = s < 60 ? [s, "second"] : s < 3600 ? [Math.floor(s / 60), "minute"] : s < 86400 ? [Math.floor(s / 3600), "hour"] : [Math.floor(s / 86400), "day"];
  return `${n} ${unit}${n === 1 ? "" : "s"} ago`;
}

function Compliance({ endpoint }: { endpoint: Endpoint }) {
  const c = endpoint.compliance;
  const label = COMPLIANCE_LABELS.find(([state]) => state === c?.state)?.[1];
  return (
    <section>
      <h3>Compliance</h3>
      {!c || !label ? (
        <p class="muted">Not tracked</p>
      ) : (
        <>
          <p>{label}</p>
          {c.reasons.length > 0 && (
            <ul>
              {c.reasons.map((r) => (
                <li key={r}>
                  {r === BehindReason.PENDING_SECURITY_TOO_LONG &&
                    `A security Update has been pending for more than ${c.behindDays} days`}
                  {r === BehindReason.SCHEDULED_PATCHING &&
                    'The last scheduled run failed, or several scheduled windows in a row were missed'}
                  {r === BehindReason.LIST_STALE && `The Update list is more than ${c.staleDays} days old`}
                </li>
              ))}
            </ul>
          )}
          {c.lastCheckFailed && <p class="muted">The last Update check failed; this is from an earlier one.</p>}
          <p class="muted">Held Updates: {c.heldCount}</p>
          {c.state === ComplianceState.BEHIND && c.reasons.includes(BehindReason.PENDING_SECURITY_TOO_LONG) && (
            <p class="muted">No security Update pending since: {when(c.behindSince)}</p>
          )}
        </>
      )}
    </section>
  );
}

function ScheduledPatching({ endpoint }: { endpoint: Endpoint }) {
  const sp = endpoint.scheduledPatching;
  const at = (ts: Timestamp | undefined) =>
    ts ? new Intl.DateTimeFormat(undefined, { dateStyle: "medium", timeStyle: "short", timeZone: sp?.timezone }).format(timestampDate(ts)) : "never";
  const range = (w: ScheduledWindow) => `${at(w.start)} to ${at(w.end)} (${sp?.timezone})`;
  const run = sp?.lastRun;
  const result = run && (run.state === ScheduledRunState.STARTED ? (run.installStatus && INSTALL_STATE[run.installStatus]) || "Started" : SCHEDULED_RUN_LABELS.find(([s]) => s === run.state)?.[1]);
  return (
    <section>
      <h3>Scheduled patching</h3>
      <p><a href={`#/environments/${endpoint.environmentId}/policy`}>Edit policy</a></p>
      {!sp ? (
        <p class="muted">Not tracked</p>
      ) : (
        <>
          {!sp.policyEnabled && <p>Update policy is off</p>}
          {sp.policyEnabled && !sp.nextWindow && <p>No upcoming window</p>}
          {sp.currentWindow && <p>Window open now until {at(sp.currentWindow.end)} ({sp.timezone})</p>}
          {sp.nextWindow && <p>{sp.currentWindow ? "Then" : "Next window"}: {range(sp.nextWindow)}</p>}
          <p class="muted">Last scheduled result: {run ? `${result}, window ${at(run.windowStart)}` : "None yet"}</p>
        </>
      )}
    </section>
  );
}

function Updates({ endpoint, failed }: { endpoint: Endpoint; failed: (e: unknown) => void }) {
  const id = endpoint.id;
  const macos = endpoint.inventory?.os?.family === "macos";
  const [result, setResult] = useState<ListPendingUpdatesResponse | undefined>(undefined);
  const [checks, setChecks] = useState(0); // Bumped after a Check now to reload the list at once.
  const [checking, setChecking] = useState(false);
  const [checked, setChecked] = useState("");
  const [checkError, setCheckError] = useState("");

  const checkNow = () => {
    setChecking(true);
    setChecked("");
    setCheckError("");
    api
      .checkUpdates({ endpointId: id })
      .then((r) => {
        const refreshed = r.metadataRefreshedAt ? `Updates refreshed ${when(r.metadataRefreshedAt)}` : "refresh time unknown";
        setChecked(`${r.regular} regular, ${r.security} security; ${refreshed}`);
        setChecks((n) => n + 1);
      })
      .catch((e: unknown) => {
        setCheckError(message(e));
      })
      .finally(() => {
        setChecking(false);
      });
  };

  useEffect(() => {
    const load = () => {
      api.listPendingUpdates({ endpointId: id }).then(setResult).catch(failed);
    };
    load();
    const timer = setInterval(load, 30_000);
    return () => {
      clearInterval(timer);
    };
  }, [id, checks]);

  return (
    <section>
      <div class="toolbar">
        <h3>Updates</h3>
        <button onClick={checkNow} disabled={checking || endpoint.revoked || !endpoint.online}>
          {checking ? "Checking…" : "Check now"}
        </button>
        {!macos && <InstallButton id={id} installed={() => setChecks((n) => n + 1)} failed={failed} />}
        {endpoint.revoked ? (
          <span class="muted">The Endpoint is Revoked</span>
        ) : (
          !endpoint.online && <span class="muted">The Endpoint is Offline</span>
        )}
      </div>
      {checked && (
        <p class="muted" role="status">
          {checked}
        </p>
      )}
      {checkError && (
        <p class="error" role="alert">
          {checkError}
        </p>
      )}
      {!result && <p class="muted">Loading…</p>}
      {result && (
        <>
          <p class="muted">{result.refreshedAt ? `Update lists refreshed ${ago(result.refreshedAt)}` : "Update lists unknown"}</p>
          {result.updates.length === 0 ? (
            <p class="muted">No pending Updates</p>
          ) : (
            <div class="scroll">
              <table>
                <thead>
                  <tr>
                    <th>Title</th>
                    <th>Versions</th>
                    <th>Severity</th>
                    <th>Advisory / KB</th>
                    <th>First seen</th>
                  </tr>
                </thead>
                <tbody>
                  {result.updates.map((u) => (
                    <tr key={`${u.title}\n${u.newVersion}`}>
                      <td>
                        {u.title} {u.security && <span class="badge security">Security</span>}
                      </td>
                      <td>
                        {u.installedVersion ?? "-"} -&gt; {u.newVersion}
                      </td>
                      <td>{u.severity ?? "-"}</td>
                      <td>{u.advisoryId ?? "-"}</td>
                      <td>{when(u.firstSeenAt)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </>
      )}
      <UpdateInstalls id={id} macos={macos} reloads={checks} failed={failed} />
    </section>
  );
}

const REBOOT_CHOICES: [RebootPolicy, string][] = [
  [RebootPolicy.NEVER, "Don't reboot"],
  [RebootPolicy.IF_REQUIRED, "Reboot if required"],
  [RebootPolicy.ALWAYS, "Always reboot"],
];

function InstallButton({ id, installed, failed }: { id: string; installed: () => void; failed: (e: unknown) => void }) {
  const [open, setOpen] = useState(false);
  const [securityOnly, setSecurityOnly] = useState(false);
  const [reboot, setReboot] = useState(RebootPolicy.NEVER);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  async function submit(e: Event) {
    e.preventDefault();
    setBusy(true);
    try {
      await api.installUpdates({ endpointId: id, securityOnly, reboot });
      setOpen(false);
      installed();
    } catch (err) {
      if (needsLogin(err)) failed(err);
      else setError(message(err));
    } finally {
      setBusy(false);
    }
  }

  function show() {
    setSecurityOnly(false);
    setReboot(RebootPolicy.NEVER);
    setError("");
    setOpen(true);
  }

  return (
    <>
      {!open && <button onClick={show}>Install</button>}
      {open && (
        <form class="stack" onSubmit={submit}>
          <fieldset>
            <legend>Updates</legend>
            <label class="check">
              <input type="radio" name="selection" checked={!securityOnly} onChange={() => setSecurityOnly(false)} /> All pending Updates
            </label>
            <label class="check">
              <input type="radio" name="selection" checked={securityOnly} onChange={() => setSecurityOnly(true)} /> Security Updates only
            </label>
          </fieldset>
          <fieldset>
            <legend>Reboot</legend>
            {REBOOT_CHOICES.map(([policy, label]) => (
              <label class="check" key={policy}>
                <input type="radio" name="reboot" checked={reboot === policy} onChange={() => setReboot(policy)} /> {label}
              </label>
            ))}
            {reboot === RebootPolicy.ALWAYS && <p class="muted">The Endpoint restarts about a minute after the install, even if nothing was installed.</p>}
          </fieldset>
          {error && <p class="error" role="alert">{error}</p>}
          <button type="submit" disabled={busy}>{busy ? "Installing…" : "Install"}</button>
          <button type="button" onClick={() => setOpen(false)}>Cancel</button>
        </form>
      )}
    </>
  );
}

const INSTALL_STATE: Record<number, string> = {
  [UpdateInstallStatus.REQUESTED]: "Requested",
  [UpdateInstallStatus.RUNNING]: "Running",
  [UpdateInstallStatus.SUCCEEDED]: "Succeeded",
  [UpdateInstallStatus.FAILED]: "Failed",
  [UpdateInstallStatus.INTERRUPTED]: "Interrupted",
  [UpdateInstallStatus.REJECTED_BUSY]: "Rejected (busy)",
  [UpdateInstallStatus.SKIPPED_OFFLINE]: "Skipped (Offline)",
};

const REBOOT_STATE: Record<number, string> = {
  [UpdateInstallRebootState.NOT_NEEDED]: "Not needed",
  [UpdateInstallRebootState.UNKNOWN]: "Unknown",
  [UpdateInstallRebootState.REBOOTING]: "Rebooting",
  [UpdateInstallRebootState.REBOOT_FAILED]: "Reboot failed",
  [UpdateInstallRebootState.BACK]: "Back",
  [UpdateInstallRebootState.NOT_BACK]: "Not back",
  [UpdateInstallRebootState.REBOOT_DEFERRED]: "Reboot deferred",
};

function rebootCell(i: UpdateInstallRecord) {
  const label = i.reboot === RebootPolicy.IF_REQUIRED || i.reboot === RebootPolicy.ALWAYS ? REBOOT_STATE[i.rebootState] : undefined;
  if (!label) return "—";
  return (
    <>
      {label}
      {i.rebootStateAt ? ` ${when(i.rebootStateAt)}` : ""}
      {i.rebootError && <div class="muted">{i.rebootError}</div>}
    </>
  );
}

function UpdateInstalls({ id, macos, reloads, failed }: { id: string; macos: boolean; reloads: number; failed: (e: unknown) => void }) {
  const [installs, setInstalls] = useState<UpdateInstallRecord[] | undefined>(undefined);
  const active = installs?.some((i) => i.status === UpdateInstallStatus.REQUESTED || i.status === UpdateInstallStatus.RUNNING) ?? false;

  useEffect(() => {
    const load = () => {
      // shortcut: first page only, no paging; add a "more" control when histories outgrow a page.
      api
        .listUpdateInstalls({ endpointId: id })
        .then((r) => setInstalls(r.updateInstalls))
        .catch(failed);
    };
    load();
    if (!active) return;
    const timer = setInterval(load, 5000);
    return () => {
      clearInterval(timer);
    };
  }, [id, reloads, active]);

  if (!installs || (macos && installs.length === 0)) return null;
  return (
    <>
      <h4>Update Installs</h4>
      {installs.length === 0 ? (
        <p class="muted">No Update Installs</p>
      ) : (
        <div class="scroll">
          <table>
            <thead>
              <tr>
                <th>State</th>
                <th>Requested</th>
                <th>Selection</th>
                <th>Reboot</th>
                <th>Results</th>
              </tr>
            </thead>
            <tbody>
              {installs.map((i) => (
                <tr key={i.id}>
                  <td>{INSTALL_STATE[i.status] ?? "Unknown"}</td>
                  <td>{when(i.createdAt)}</td>
                  <td>{i.selection === UpdateSelection.SECURITY ? "Security" : "All"}</td>
                  <td>{rebootCell(i)}</td>
                  <td>
                    {i.results.map((r) => (
                      <div key={r.package}>
                        {r.package}{" "}
                        {r.status === UpdateResultStatus.INSTALLED
                          ? "installed"
                          : r.status === UpdateResultStatus.FAILED
                            ? `failed${r.exitCode === undefined ? "" : ` (exit code ${r.exitCode})`}`
                            : r.status === UpdateResultStatus.HELD
                              ? "held"
                              : r.status === UpdateResultStatus.BLOCKED_BY_HOLD
                                ? "blocked by hold"
                                : "not pending"}
                      </div>
                    ))}
                    {i.held.length > 0 && <div class="muted">Held: {i.held.join(", ")}</div>}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </>
  );
}

const RESOURCES = [
  { key: "cpuThresholdPercent", envKey: "cpuThresholdPercent", label: "CPU" },
  { key: "memoryThresholdPercent", envKey: "memoryThresholdPercent", label: "Memory" },
  { key: "diskThresholdPercent", envKey: "diskThresholdPercent", label: "Disk" },
] as const;

function AlertSettings({ endpoint, saved, failed }: { endpoint: Endpoint; saved: () => void; failed: (e: unknown) => void }) {
  const [enabled, setEnabled] = useState(endpoint.alertsEnabled);
  const [threshold, setThreshold] = useState(endpoint.offlineThresholdMinutes?.toString() ?? "");
  const [invalid, setInvalid] = useState(false);
  const [resources, setResources] = useState(RESOURCES.map(({ key }) => endpoint[key]?.toString() ?? ""));
  const [percentInvalid, setPercentInvalid] = useState(false);
  const [environment, setEnvironment] = useState<Environment | undefined>(undefined);

  useEffect(() => {
    all(async (pageToken) => {
      const r = await api.listEnvironments({ pageToken });
      return { items: r.environments, next: r.nextPageToken };
    })
      .then((list) => {
        setEnvironment(list.find((e) => e.id === endpoint.environmentId));
      })
      .catch(failed);
  }, [endpoint.environmentId]);

  const save = (e: Event) => {
    e.preventDefault();
    const blank = threshold.trim() === "";
    const offlineThresholdMinutes = blank ? undefined : thresholdMinutes(threshold);
    setInvalid(!blank && offlineThresholdMinutes === undefined);
    const percents = resources.map((r) => (r.trim() === "" ? undefined : thresholdPercent(r)));
    const badPercent = resources.some((r, i) => r.trim() !== "" && percents[i] === undefined);
    setPercentInvalid(badPercent);
    if ((!blank && offlineThresholdMinutes === undefined) || badPercent) return;
    const [cpuThresholdPercent, memoryThresholdPercent, diskThresholdPercent] = percents;
    api
      .setEndpointAlertSettings({ endpointId: endpoint.id, alertsEnabled: enabled, offlineThresholdMinutes, cpuThresholdPercent, memoryThresholdPercent, diskThresholdPercent })
      .then(saved)
      .catch(failed);
  };
  const effective = endpoint.offlineThresholdMinutes ?? environment?.offlineThresholdMinutes;
  return (
    <section>
      <h3>Alerts</h3>
      <form class="inline" onSubmit={save}>
        <label>
          <input
            type="checkbox"
            checked={enabled}
            onInput={(e) => {
              setEnabled(e.currentTarget.checked);
            }}
          />{" "}
          Alerts on
        </label>
        <label>
          Offline threshold (minutes){" "}
          <input
            inputMode="numeric"
            placeholder="Environment default"
            value={threshold}
            onInput={(e) => {
              setThreshold(e.currentTarget.value);
            }}
          />
        </label>
        {RESOURCES.map(({ key, envKey, label }, i) => (
          <label key={key}>
            {label} threshold (%){" "}
            <input
              inputMode="numeric"
              placeholder={environment ? (environment[envKey] === 0 ? "Environment: off" : `Environment: ${environment[envKey]}`) : "Environment default"}
              value={resources[i]}
              onInput={(e) => {
                const v = e.currentTarget.value;
                setResources(resources.map((r, j) => (j === i ? v : r)));
              }}
            />
          </label>
        ))}
        <button type="submit">Save</button>
      </form>
      {invalid && (
        <p class="error" role="alert">
          {THRESHOLD_ERROR}
        </p>
      )}
      {percentInvalid && (
        <p class="error" role="alert">
          {PERCENT_ERROR}
        </p>
      )}
      {effective !== undefined && <p class="muted">Alerts after about {effective} minutes offline.</p>}
    </section>
  );
}

const AGENT_UPDATE_STATE: Record<number, string> = {
  [AgentUpdateStatus.PENDING]: "Updating",
  [AgentUpdateStatus.SUCCEEDED]: "Updated",
  [AgentUpdateStatus.FAILED]: "Update failed",
};

const SERVICE_STATE: Record<number, string> = {
  [ServiceStatus.RUNNING]: "Running",
  [ServiceStatus.STOPPED]: "Not running",
  [ServiceStatus.NOT_FOUND]: "Not found",
};

function Services({ endpoint }: { endpoint: Endpoint }) {
  if (endpoint.services.length === 0) return null;
  return (
    <section>
      <h3>Services</h3>
      <dl class="inventory">
        {endpoint.services.map((s) => (
          <Fragment key={s.name}>
            <dt>{s.name}</dt>
            <dd>{SERVICE_STATE[s.status] ?? "Unknown"}</dd>
          </Fragment>
        ))}
      </dl>
    </section>
  );
}

function Tags({ endpoint, setEndpoint, failed }: { endpoint: Endpoint; setEndpoint: (e: Endpoint) => void; failed: (e: unknown) => void }) {
  const [tag, setTag] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  async function run(call: () => Promise<Endpoint>, added: boolean) {
    setBusy(true);
    setError("");
    try {
      setEndpoint(await call());
      if (added) setTag("");
    } catch (err) {
      if (needsLogin(err)) failed(err);
      else setError(message(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <section>
      <h3>Tags</h3>
      {endpoint.tags.length === 0 ? (
        <p class="muted">No tags</p>
      ) : (
        <ul>
          {endpoint.tags.map((t) => (
            <li key={t}>
              {t}
              {!endpoint.revoked && (
                <>
                  {" "}
                  <button type="button" aria-label={`Remove tag ${t}`} disabled={busy} onClick={() => void run(() => api.removeEndpointTag({ endpointId: endpoint.id, tag: t }), false)}>
                    Remove
                  </button>
                </>
              )}
            </li>
          ))}
        </ul>
      )}
      {!endpoint.revoked && (
        <form
          class="inline"
          onSubmit={(e) => {
            e.preventDefault();
            void run(() => api.addEndpointTag({ endpointId: endpoint.id, tag }), true);
          }}
        >
          <label>
            Add tag{" "}
            <input value={tag} onInput={(e) => setTag(e.currentTarget.value)} />
          </label>{" "}
          <button type="submit" disabled={busy}>
            Add
          </button>
        </form>
      )}
      {error && <p class="error" role="alert">{error}</p>}
    </section>
  );
}

function Agent({ endpoint, updated, failed }: { endpoint: Endpoint; updated: () => void; failed: (e: unknown) => void }) {
  const [releases, setReleases] = useState<AgentRelease[] | undefined>(undefined);
  const [version, setVersion] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const current = endpoint.agentVersion || endpoint.inventory?.agentVersion || "";
  const target = endpoint.agentTarget;
  const latest = endpoint.latestAgentUpdate;
  const pending = latest?.status === AgentUpdateStatus.PENDING;

  useEffect(() => {
    api
      .listAgentReleases({})
      .then((r) => setReleases(r.releases))
      .catch(failed);
  }, [endpoint.id]);
  // Poll while an update is pending: the Agent restarts and says hello on the new version.
  useEffect(() => {
    if (!pending) return;
    const timer = setInterval(updated, 5_000);
    return () => clearInterval(timer);
  }, [pending]);

  const choices = (releases ?? []).filter((r) => r.targets.includes(target) && r.version !== current).map((r) => r.version);
  const chosen = choices.includes(version) ? version : (choices[0] ?? "");

  async function submit(e: Event) {
    e.preventDefault();
    setBusy(true);
    setError("");
    try {
      await api.updateAgent({ endpointId: endpoint.id, version: chosen });
      updated();
    } catch (err) {
      if (needsLogin(err)) failed(err);
      else setError(message(err));
    } finally {
      setBusy(false);
    }
  }

  let note = "";
  if (endpoint.revoked) {
    // A Revoked Endpoint has no Session: nothing to offer.
  } else if (!target) note = "This Agent is too old to update itself. Update it by hand once; later versions update from here.";
  else if (releases && choices.length === 0) note = releases.length === 0 ? "The Server has no Agent releases. An Admin adds them to the Server's Agent releases folder." : `No other release has a binary for ${target}.`;
  else if (!endpoint.online) note = "The Endpoint must be Online to update its Agent.";

  return (
    <section>
      <h3>Agent</h3>
      <dl class="inventory">
        <dt>Version</dt>
        <dd>{current || <span class="muted">unknown</span>}</dd>
        <dt>Platform</dt>
        <dd>{target || <span class="muted">unknown</span>}</dd>
        {latest && (
          <>
            <dt>Last update</dt>
            <dd>
              {AGENT_UPDATE_STATE[latest.status] ?? "Unknown"} to {latest.version}, {when(latest.createdAt)} by {latest.operatorUsername}
              {latest.error && <span class="error"> · {latest.error}</span>}
            </dd>
          </>
        )}
      </dl>
      {note && <p class="muted">{note}</p>}
      {!note && !endpoint.revoked && choices.length > 0 && (
        <form class="inline" onSubmit={submit}>
          <label>
            Update to{" "}
            <select value={chosen} onChange={(e) => setVersion((e.target as HTMLSelectElement).value)} disabled={pending || busy}>
              {choices.map((v) => (
                <option key={v} value={v}>
                  {v}
                </option>
              ))}
            </select>
          </label>{" "}
          <button type="submit" disabled={pending || busy}>
            {pending ? "Updating…" : busy ? "Sending…" : "Update Agent"}
          </button>
        </form>
      )}
      {!note && !endpoint.revoked && choices.length > 0 && <p class="muted">The Agent downloads the release from the Server, checks it and restarts on it. The Endpoint is Offline for a few seconds.</p>}
      {error && <p class="error" role="alert">{error}</p>}
    </section>
  );
}

function Inventory({ endpoint }: { endpoint: Endpoint }) {
  const inv = endpoint.inventory;
  const rows: [string, string][] = [
    ["Paired", when(endpoint.pairedAt)],
    ["Last seen", endpoint.online ? "now" : when(endpoint.lastSeenAt)],
    ["Up since", endpoint.bootTime ? when(endpoint.bootTime) : ""],
  ];
  if (endpoint.rebootRequired === RebootRequired.YES) {
    rows.splice(3, 0, ["Reboot required", endpoint.rebootRequiredSince ? `Yes, since ${when(endpoint.rebootRequiredSince)}` : "Yes"]);
  } else if (endpoint.rebootRequired === RebootRequired.UNKNOWN) {
    rows.splice(3, 0, ["Reboot required", "Unknown"]);
  }
  if (inv) {
    const os = inv.os;
    const cpu = inv.cpu;
    const updates = inv.updates;
    const count = (n: number | undefined) => (n === undefined ? "unknown" : String(n));
    rows.push(
      ["OS", os ? `${os.name} ${os.version}`.trim() : ""],
      ["Virtualization", os?.virtSystem === "none" ? "none (physical)" : [os?.virtSystem, os?.virtRole].filter(Boolean).join(" ")],
      ["CPU", cpu ? `${cpu.brand} · ${cpu.coreCount} cores / ${cpu.threadCount} threads` : ""],
      ["Memory", bytes(inv.memoryTotalBytes)],
      ["Disks", inv.disks.map((d) => `${d.mountPoint || d.name} ${bytes(d.totalBytes)}`).join(", ")],
      ["Network", inv.interfaces.map((i) => `${i.name} ${[...i.ipv4, ...i.ipv6].join(" ")}`.trim()).join("; ")],
      ["Pending updates", updates ? `${count(updates.regular)} regular, ${count(updates.security)} security` : "unknown"],
      ["Timezone", inv.timezone],
      ["System UUID", inv.systemUuid],
      ["Agent version", inv.agentVersion],
      ["Inventory collected", when(inv.collectedAt)],
    );
  }
  return (
    <section>
      <h3>Inventory</h3>
      {!inv && <p class="muted">The Agent hasn't sent an Inventory yet.</p>}
      <dl class="inventory">
        {rows.map(([k, v]) => (
          <Fragment key={k}>
            <dt>{k}</dt>
            <dd>{v || <span class="muted">unknown</span>}</dd>
          </Fragment>
        ))}
      </dl>
    </section>
  );
}

function Software({ id, failed }: { id: string; failed: (e: unknown) => void }) {
  const [result, setResult] = useState<{ items: SoftwareItem[]; at: Timestamp | undefined } | undefined>(undefined);
  const [filter, setFilter] = useState("");

  useEffect(() => {
    api
      .listInstalledSoftware({ endpointId: id })
      .then((r) => {
        setResult({ items: r.items, at: r.reportedAt });
      })
      .catch(failed);
  }, [id]);

  const needle = filter.trim().toLowerCase();
  const shown = result?.items.filter((i) => !needle || `${i.name}\n${i.publisher ?? ""}`.toLowerCase().includes(needle)) ?? [];

  return (
    <section>
      <div class="toolbar">
        <h3>Software</h3>
        {result && result.items.length > 0 && (
          <input
            type="search"
            placeholder="Filter by name or publisher"
            aria-label="Filter software"
            value={filter}
            onInput={(e) => {
              setFilter(e.currentTarget.value);
            }}
          />
        )}
      </div>
      {!result && <p class="muted">Loading…</p>}
      {result && !result.at && <p class="muted">The Agent hasn't reported its installed software yet.</p>}
      {result?.at && (
        <>
          <p class="muted">
            {needle ? `${shown.length} of ${result.items.length}` : result.items.length} installed, as reported {ago(result.at)}
          </p>
          {shown.length > 0 && (
            <div class="scroll">
              <table>
                <thead>
                  <tr>
                    <th>Name</th>
                    <th>Version</th>
                    <th>Publisher</th>
                    <th>Architecture</th>
                  </tr>
                </thead>
                <tbody>
                  {shown.map((i, n) => (
                    <tr key={`${i.name}\n${i.version}\n${i.architecture ?? ""}\n${n}`}>
                      <td>{i.name}</td>
                      <td>{i.version || "-"}</td>
                      <td>{i.publisher ?? "-"}</td>
                      <td>{i.architecture ?? "-"}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </>
      )}
    </section>
  );
}

function Charts({ id, failed }: { id: string; failed: (e: unknown) => void }) {
  const [range, setRange] = useState(3600); // Seconds.
  const [data, setData] = useState<{ from: number; to: number; samples: Sample[] } | undefined>(undefined);

  useEffect(() => {
    const load = () => {
      const to = Date.now();
      const from = to - range * 1000;
      void all(async (pageToken) => {
        const r = await api.listSamples({
          endpointId: id,
          start: timestampFromDate(new Date(from)),
          end: timestampFromDate(new Date(to)),
          pageSize: 1000,
          pageToken,
        });
        return { items: r.samples, next: r.nextPageToken };
      })
        .then((samples) => {
          setData({ from, to, samples });
        })
        .catch(failed);
    };
    load();
    const timer = setInterval(load, 30_000);
    return () => {
      clearInterval(timer);
    };
  }, [id, range]);

  const samples = data?.samples ?? [];
  const line = (f: (s: Sample) => number) => samples.map((s): [number, number] => [ms(s.collectedAt), f(s)]);
  const sum = <T,>(f: (s: Sample) => T[], g: (x: T) => bigint) => line((s) => f(s).reduce((a, x) => a + Number(g(x)), 0));
  const props = { from: data?.from ?? 0, to: data?.to ?? 1 };

  return (
    <section>
      <div class="toolbar">
        <h3>Monitoring</h3>
        <label>
          Range{" "}
          <select
            value={range}
            onChange={(e) => {
              setRange(Number(e.currentTarget.value));
            }}
          >
            {RANGES.map(([secs, label]) => (
              <option key={secs} value={secs}>
                {label}
              </option>
            ))}
          </select>
        </label>
      </div>
      {data === undefined ? (
        <p class="muted">Loading…</p>
      ) : samples.length === 0 ? (
        <p class="muted">No Samples in this range.</p>
      ) : (
        <div class="charts">
          <Chart {...props} title="CPU" max={100} format={pct} series={[{ label: "used", points: line((s) => s.cpuUsagePercent) }]} />
          <Chart
            {...props}
            title="Memory"
            max={100}
            format={pct}
            series={[
              {
                label: "used",
                points: line((s) => (s.memoryTotalBytes ? (Number(s.memoryUsedBytes) / Number(s.memoryTotalBytes)) * 100 : 0)),
              },
            ]}
          />
          <Chart
            {...props}
            title="Disk"
            format={rate}
            series={[
              { label: "read", points: sum((s) => s.disks, (d) => d.readBytesPerSec) },
              { label: "write", points: sum((s) => s.disks, (d) => d.writeBytesPerSec) },
            ]}
          />
          <Chart
            {...props}
            title="Network"
            format={rate}
            series={[
              { label: "in", points: sum((s) => s.interfaces, (i) => i.rxBytesPerSec) },
              { label: "out", points: sum((s) => s.interfaces, (i) => i.txBytesPerSec) },
            ]}
          />
        </div>
      )}
    </section>
  );
}

const W = 600;
const H = 120;

// shortcut: lines join straight across Offline gaps; break them if that misleads Operators.
function Chart(p: {
  title: string;
  from: number;
  to: number;
  series: { label: string; points: [number, number][] }[]; // [time in ms, value]
  max?: number;
  format: (v: number) => string;
}) {
  const top = p.max ?? Math.max(1, ...p.series.flatMap((s) => s.points.map(([, v]) => v)));
  const x = (t: number) => (((t - p.from) / (p.to - p.from)) * W).toFixed(1);
  const y = (v: number) => (H - (Math.min(v, top) / top) * H).toFixed(1);
  return (
    <figure class="chart">
      <figcaption>
        <strong>{p.title}</strong>{" "}
        {p.series.map((s, i) => {
          const last = s.points.at(-1)?.[1];
          return (
            <Fragment key={s.label}>
              {" "}
              <span class={`key key${i}`}>
                {s.label} {last === undefined ? "–" : p.format(last)}
              </span>
            </Fragment>
          );
        })}
        <span class="muted"> · scale {p.format(top)}</span>
      </figcaption>
      <svg viewBox={`0 0 ${W} ${H}`} preserveAspectRatio="none" role="img" aria-label={`${p.title} chart`}>
        {p.series.map((s, i) => (
          <polyline key={s.label} class={`line key${i}`} points={s.points.map(([t, v]) => `${x(t)},${y(v)}`).join(" ")} />
        ))}
      </svg>
    </figure>
  );
}

function Processes({ id, failed }: { id: string; failed: (e: unknown) => void }) {
  const [result, setResult] = useState<{ list: ProcessInfo[]; at: Timestamp | undefined } | undefined>(undefined);
  const [busy, setBusy] = useState(false);

  const fetchList = () => {
    setBusy(true);
    api
      .getProcessList({ endpointId: id })
      .then((r) => {
        setResult({ list: [...r.processes].sort((a, b) => b.cpuUsagePercent - a.cpuUsagePercent), at: r.receivedAt });
      })
      .catch(failed)
      .finally(() => {
        setBusy(false);
      });
  };

  return (
    <section>
      <div class="toolbar">
        <h3>Processes</h3>
        <button onClick={fetchList} disabled={busy}>
          {busy ? "Asking the Agent…" : result ? "Refresh" : "Get processes"}
        </button>
      </div>
      {result && (
        <>
          <p class="muted">
            {result.list.length} processes as of {when(result.at)}
          </p>
          <div class="scroll">
            <table>
              <thead>
                <tr>
                  <th>PID</th>
                  <th>Name</th>
                  <th>CPU</th>
                  <th>Memory</th>
                  <th>Disk read/write</th>
                  <th>Command line</th>
                </tr>
              </thead>
              <tbody>
                {result.list.map((p) => (
                  <tr key={p.pid}>
                    <td>{p.pid}</td>
                    <td>{p.name}</td>
                    <td>{pct(p.cpuUsagePercent)}</td>
                    <td>{bytes(p.memoryBytes)}</td>
                    <td>
                      {rate(Number(p.diskReadBytesPerSec))} / {rate(Number(p.diskWriteBytesPerSec))}
                    </td>
                    <td class="cmdline">{p.commandLine.join(" ")}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </>
      )}
    </section>
  );
}

export const decoder = new TextDecoder(); // Output may not be UTF-8; invalid bytes show as U+FFFD.

export function outcome(c: CommandRecord): string {
  if (c.status === CommandStatus.DISPATCHED) return "Running…";
  if (c.status === CommandStatus.OUTCOME_UNKNOWN) return "Outcome unknown";
  const r = c.result;
  if (!r) return "Completed";
  if (r.timedOut) return "Timed out";
  return r.exitCode === undefined ? "Killed" : `Exit ${r.exitCode}`;
}

function Commands({ endpoint, failed }: { endpoint: Endpoint; failed: (e: unknown) => void }) {
  const windows = endpoint.inventory?.os?.family === "windows";
  const [interpreter, setInterpreter] = useState<Interpreter | undefined>(undefined);
  const [script, setScript] = useState("");
  const [timeout, setTimeoutSeconds] = useState(300);
  const [busy, setBusy] = useState(false);
  const [history, setHistory] = useState<CommandRecord[] | undefined>(undefined);
  const [runs, setRuns] = useState(0); // Bumped after RunCommand to reload the history at once.

  const running = history?.some((c) => c.status === CommandStatus.DISPATCHED) ?? false;

  useEffect(() => {
    const load = () => {
      // shortcut: newest 100 only; page through ListCommands if Operators need older history here.
      api
        .listCommands({ endpointId: endpoint.id, pageSize: 100 })
        .then((r) => {
          setHistory(r.commands);
        })
        .catch(failed);
    };
    load();
    const timer = setInterval(load, running ? 3000 : 30_000); // Poll fast while a Command is running.
    return () => {
      clearInterval(timer);
    };
  }, [endpoint.id, running, runs]);

  async function submit(e: Event) {
    e.preventDefault();
    setBusy(true);
    try {
      await api.runCommand({
        endpointId: endpoint.id,
        interpreter: interpreter ?? (windows ? Interpreter.POWERSHELL : Interpreter.SH),
        script,
        timeoutSeconds: timeout,
      });
      setScript("");
      setRuns((n) => n + 1);
    } catch (err) {
      failed(err);
    } finally {
      setBusy(false);
    }
  }

  return (
    <section>
      <h3>Run a Command</h3>
      <form
        class="command"
        onSubmit={(e) => {
          void submit(e);
        }}
      >
        <div class="toolbar">
          <label>
            Interpreter{" "}
            <select
              value={interpreter ?? (windows ? Interpreter.POWERSHELL : Interpreter.SH)}
              onChange={(e) => {
                setInterpreter(Number(e.currentTarget.value) as Interpreter);
              }}
            >
              {INTERPRETERS.map(([v, label]) => (
                <option key={v} value={v}>
                  {label}
                </option>
              ))}
            </select>
          </label>
          <label>
            Timeout (seconds){" "}
            <input
              type="number"
              min={1}
              max={3600}
              value={timeout}
              onInput={(e) => {
                setTimeoutSeconds(Number(e.currentTarget.value));
              }}
              required
            />
          </label>
        </div>
        <textarea
          aria-label="Script"
          rows={5}
          value={script}
          onInput={(e) => {
            setScript(e.currentTarget.value);
          }}
          required
        />
        <div>
          <button type="submit" disabled={busy || endpoint.revoked || !endpoint.online}>
            {busy ? "Sending…" : "Run"}
          </button>{" "}
          {endpoint.revoked ? (
            <span class="muted">The Endpoint is Revoked.</span>
          ) : (
            !endpoint.online && <span class="muted">The Endpoint is Offline; Commands are never queued.</span>
          )}
        </div>
      </form>

      <h3>Command history</h3>
      {history === undefined ? (
        <p class="muted">Loading…</p>
      ) : history.length === 0 ? (
        <p class="muted">No Commands yet.</p>
      ) : (
        history.map((c) => (
          <details key={c.id} class="history">
            <summary>
              {when(c.createdAt)} · {c.operatorUsername} · {INTERPRETERS.find(([v]) => v === c.interpreter)?.[1] ?? "?"} ·{" "}
              <strong>{outcome(c)}</strong>
            </summary>
            <pre>{c.script}</pre>
            {c.result && (
              <>
                <h4>stdout</h4>
                <pre>{decoder.decode(c.result.stdout)}</pre>
                <h4>stderr</h4>
                <pre>{decoder.decode(c.result.stderr)}</pre>
                {c.result.truncated && <p class="muted">Output was truncated by the Agent.</p>}
              </>
            )}
          </details>
        ))
      )}
    </section>
  );
}
