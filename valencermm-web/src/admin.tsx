import { useEffect, useLayoutEffect, useState } from "preact/hooks";
import { timestampDate } from "@bufbuild/protobuf/wkt";
import { UpdateSelection } from "./gen/valencermm/common/v1/common_pb";
import { UpdateRebootPolicy, type CreatePairingTokenResponse, type Environment, type EnvironmentWebhook, type OperatorInfo, type PairingToken, type UpdatePolicy } from "./gen/valencermm/operator/v1/operator_pb";
import { AuditLog } from "./audit";
import { RunOnEnvironment } from "./batch";
import { all, api, message, needsLogin, PERCENT_ERROR, POLICY_DAYS_ERROR, policyDays, policyStatusLines, THRESHOLD_ERROR, thresholdMinutes, thresholdPercent, when } from "./api";

// Same one-liners as `valencermm pairing-token create` (valencermm-cli/src/main.rs).
const RELEASES = "https://github.com/mtelahun/valence-rmm/releases/latest/download";

const EXPIRIES: [number, string][] = [
  [0, "Server default (7 days)"],
  [3600, "1 hour"],
  [86400, "1 day"],
  [30 * 86400, "30 days"],
];

const ENVIRONMENT_TABS: [string, string][] = [
  ["overview", "Overview"],
  ["policy", "Update policy"],
  ["alerts", "Alerts"],
  ["webhooks", "Webhooks"],
  ["tokens", "Pairing Tokens"],
  ["audit", "Audit"],
];
const ADMIN_ONLY_TABS = ["alerts", "webhooks"];

const OPERATOR_TABS: [string, string][] = [
  ["account", "Your account"],
  ["operators", "Operators"],
];

function Tabs({ tabs, current, href }: { tabs: [string, string][]; current: string; href: (key: string) => string }) {
  return (
    <nav class="tabs" aria-label="Sections">
      {tabs.map(([key, label]) => (
        <a
          key={key}
          href={href(key)}
          aria-current={key === current ? "page" : undefined}
        >
          {label}
        </a>
      ))}
    </nav>
  );
}

function failHandler(onSessionEnded: () => void, setError: (m: string) => void) {
  return (e: unknown) => {
    if (needsLogin(e)) onSessionEnded();
    else setError(message(e));
  };
}

export function Environments({ isAdmin, selected, tab: wanted, onSessionEnded }: { isAdmin: boolean; selected: string; tab?: string; onSessionEnded: () => void }) {
  const tabs = ENVIRONMENT_TABS.filter(([key]) => isAdmin || !ADMIN_ONLY_TABS.includes(key));
  // An unknown tab, or one this Operator can't see, shows Overview.
  const tab = tabs.some(([key]) => key === wanted) ? (wanted as string) : "overview";
  const [environments, setEnvironments] = useState<Environment[] | undefined>(undefined);
  const [name, setName] = useState("");
  const [owner, setOwner] = useState("");
  const [error, setError] = useState("");
  const failed = failHandler(onSessionEnded, setError);

  const load = () => {
    all(async (pageToken) => {
      const r = await api.listEnvironments({ pageToken });
      return { items: r.environments, next: r.nextPageToken };
    })
      .then((list) => {
        setEnvironments(list);
        setError("");
      })
      .catch(failed);
  };
  useEffect(load, []);

  const create = (e: Event) => {
    e.preventDefault();
    api
      .createEnvironment({ name, owner })
      .then((env) => {
        setName("");
        setOwner("");
        location.hash = `#/environments/${env.id}`;
        load();
      })
      .catch(failed);
  };

  const current = environments?.find((e) => e.id === selected);

  return (
    <main>
      <div class="toolbar">
        <h2>Environments</h2>
        {isAdmin && (
          <form class="inline" onSubmit={create}>
            <input
              aria-label="New Environment name"
              placeholder="New Environment name"
              value={name}
              onInput={(e) => {
                setName(e.currentTarget.value);
              }}
              required
            />
            <input
              aria-label="Owner (optional)"
              placeholder="Owner (optional)"
              maxLength={200}
              value={owner}
              onInput={(e) => {
                setOwner(e.currentTarget.value);
              }}
            />
            <button type="submit">Create</button>
          </form>
        )}
      </div>
      {error && <p class="error" role="alert">{error}</p>}
      {environments === undefined ? (
        <p class="muted">Loading…</p>
      ) : environments.length === 0 ? (
        <p class="muted">No Environments yet. Create one to start pairing Endpoints.</p>
      ) : (
        <div class="scroll">
          <table>
            <thead>
              <tr>
                <th>Name</th>
                <th>Owner</th>
                <th>Created</th>
              </tr>
            </thead>
            <tbody>
              {environments.map((env) => (
                <tr key={env.id} class={env.id === selected ? "selected" : ""}>
                  <td>
                    <a href={`#/environments/${env.id}/${tab}`}>{env.name}</a>
                  </td>
                  <td>{env.owner}</td>
                  <td>{when(env.createdAt)}</td>
                </tr>
              ))}
            </tbody>
        </table>
        </div>
      )}
      {current && <Tabs tabs={tabs} current={tab} href={(key) => `#/environments/${current.id}/${key}`} />}
      {current && tab === "overview" && (
        <>
          <OwnerForm key={current.id} environment={current} saved={load} failed={failed} />
          <RunOnEnvironment key={current.id} environment={current} failed={failed} />
          {isAdmin && (
            <DeleteEnvironment
              key={current.id}
              environment={current}
              deleted={() => {
                location.hash = "#/environments";
                load();
              }}
              onSessionEnded={onSessionEnded}
            />
          )}
        </>
      )}
      {current && tab === "policy" && <UpdatePolicySettings key={current.id} environment={current} failed={failed} />}
      {current && isAdmin && tab === "alerts" && <AlertSettings key={current.id} environment={current} saved={load} failed={failed} />}
      {current && isAdmin && tab === "webhooks" && <Webhooks key={current.id} environment={current} failed={failed} />}
      {current && tab === "tokens" && <PairingTokens key={current.id} environment={current} failed={failed} />}
      {current && tab === "audit" && (
        <section>
          <h3>Audit</h3>
          <AuditLog key={current.id} environmentId={current.id} onSessionEnded={onSessionEnded} />
        </section>
      )}
    </main>
  );
}

function DeleteEnvironment({ environment, deleted, onSessionEnded }: { environment: Environment; deleted: () => void; onSessionEnded: () => void }) {
  const [confirming, setConfirming] = useState(false);
  const [typed, setTyped] = useState("");
  const [error, setError] = useState("");
  const failed = failHandler(onSessionEnded, setError);
  const remove = (e: Event) => {
    e.preventDefault();
    api.deleteEnvironment({ id: environment.id, confirmName: typed }).then(deleted).catch(failed);
  };
  return (
    <section>
      <div class="toolbar">
        <h3>Delete {environment.name}</h3>
        {confirming ? (
          <form class="inline" onSubmit={remove}>
            <label>
              Type {environment.name} to delete it{" "}
              <input
                autoComplete="off"
                value={typed}
                onInput={(e) => {
                  setTyped(e.currentTarget.value);
                }}
              />
            </label>
            <button type="submit" class="danger" disabled={typed !== environment.name}>
              Confirm delete
            </button>
            <button
              type="button"
              onClick={() => {
                setConfirming(false);
                setError("");
              }}
            >
              Cancel
            </button>
          </form>
        ) : (
          <button type="button" class="danger" onClick={() => setConfirming(true)}>
            Delete
          </button>
        )}
      </div>
      {error && <p class="error" role="alert">{error}</p>}
    </section>
  );
}

function OwnerForm({ environment, saved, failed }: { environment: Environment; saved: () => void; failed: (e: unknown) => void }) {
  const [owner, setOwner] = useState(environment.owner);
  const save = (e: Event) => {
    e.preventDefault();
    api.updateEnvironment({ id: environment.id, owner }).then(saved).catch(failed);
  };
  return (
    <section>
      <div class="toolbar">
        <h3>Owner for {environment.name}</h3>
        <form class="inline" onSubmit={save}>
          <label>
            Owner{" "}
            <input
              maxLength={200}
              value={owner}
              onInput={(e) => {
                setOwner(e.currentTarget.value);
              }}
            />
          </label>
          <button type="submit">Save</button>
        </form>
      </div>
    </section>
  );
}

const WEEKDAYS = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];

type PolicyForm = {
  enabled: boolean;
  days: number[];
  startTime: string;
  lengthHours: string;
  selection: UpdateSelection;
  reboot: UpdateRebootPolicy;
  timezone: string;
  behindDays: string;
  behindWindows: string;
  staleDays: string;
};

const EMPTY_POLICY: PolicyForm = {
  enabled: false,
  days: [],
  startTime: "",
  lengthHours: "",
  selection: UpdateSelection.ALL,
  reboot: UpdateRebootPolicy.NEVER,
  timezone: "",
  behindDays: "",
  behindWindows: "",
  staleDays: "",
};

function UpdatePolicySettings({ environment, failed }: { environment: Environment; failed: (e: unknown) => void }) {
  const [form, setForm] = useState<PolicyForm>(EMPTY_POLICY);
  const [loaded, setLoaded] = useState(false);
  const [invalid, setInvalid] = useState(false);
  const [error, setError] = useState("");
  const [done, setDone] = useState(false);
  const [lines, setLines] = useState<string[]>([]);

  const fail = (e: unknown) => {
    if (needsLogin(e)) failed(e);
    else setError(message(e));
  };
  const loadStatus = () =>
    api
      .getUpdatePolicyStatus({ environmentId: environment.id })
      .then((st) => { setLines(policyStatusLines(st)); })
      .catch(fail);
  const show = (p: UpdatePolicy) => {
    setForm({
      enabled: p.enabled,
      days: p.days,
      startTime: p.startTime,
      lengthHours: p.lengthHours.toString(),
      // A never-configured policy has unspecified enums; default them so a save is not refused for that.
      selection: p.selection || UpdateSelection.ALL,
      reboot: p.reboot || UpdateRebootPolicy.NEVER,
      timezone: p.timezone,
      behindDays: p.behindDays.toString(),
      behindWindows: p.behindWindows.toString(),
      staleDays: p.staleDays.toString(),
    });
  };
  useEffect(() => {
    api
      .getUpdatePolicy({ environmentId: environment.id })
      .then((r) => {
        show(r);
        setLoaded(true);
      })
      .catch(fail);
    void loadStatus();
  }, []);

  const edit = (change: Partial<PolicyForm>) => {
    setForm({ ...form, ...change });
    setDone(false);
    setError("");
    setInvalid(false);
  };
  const toggleDay = (d: number, on: boolean) => {
    edit({ days: on ? [...form.days, d].sort() : form.days.filter((x) => x !== d) });
  };
  const save = (e: Event) => {
    e.preventDefault();
    setDone(false);
    setError("");
    const behindDays = policyDays(form.behindDays);
    const behindWindows = policyDays(form.behindWindows);
    const staleDays = policyDays(form.staleDays);
    setInvalid(behindDays === undefined || behindWindows === undefined || staleDays === undefined);
    if (behindDays === undefined || behindWindows === undefined || staleDays === undefined) return;
    const policy = {
      enabled: form.enabled,
      days: form.days,
      startTime: form.startTime,
      lengthHours: Number(form.lengthHours),
      selection: form.selection,
      reboot: form.reboot,
      timezone: form.timezone,
      behindDays,
      behindWindows,
      staleDays,
    };
    api
      .setUpdatePolicy({ environmentId: environment.id, policy })
      .then(async (r) => {
        show(r);
        setDone(true);
        await loadStatus();
      })
      .catch(fail);
  };
  return (
    <section>
      <div class="toolbar">
        <h3>Update policy for {environment.name}</h3>
      </div>
      {lines.map((l) => (
        <p key={l}>{l}</p>
      ))}
      <form class="stack" onSubmit={save}>
        <label class="check">
          <input type="checkbox" checked={form.enabled} onChange={(e) => { edit({ enabled: e.currentTarget.checked }); }} /> On
        </label>
        <fieldset>
          <legend>Days</legend>
          {WEEKDAYS.map((name, i) => (
            <label key={name} class="check">
              <input type="checkbox" checked={form.days.includes(i + 1)} onChange={(e) => { toggleDay(i + 1, e.currentTarget.checked); }} /> {name}
            </label>
          ))}
        </fieldset>
        <label>
          Start time
          <input type="time" value={form.startTime} onInput={(e) => { edit({ startTime: e.currentTarget.value }); }} />
        </label>
        <label>
          Length (hours)
          <input type="number" min={1} max={8} value={form.lengthHours} onInput={(e) => { edit({ lengthHours: e.currentTarget.value }); }} />
        </label>
        <fieldset>
          <legend>Updates</legend>
          <label class="check">
            <input type="radio" name="selection" checked={form.selection === UpdateSelection.ALL} onChange={() => { edit({ selection: UpdateSelection.ALL }); }} /> All Updates
          </label>
          <label class="check">
            <input type="radio" name="selection" checked={form.selection === UpdateSelection.SECURITY} onChange={() => { edit({ selection: UpdateSelection.SECURITY }); }} /> Security only
          </label>
        </fieldset>
        <label>
          Reboot
          <select value={form.reboot} onChange={(e) => { edit({ reboot: Number(e.currentTarget.value) }); }}>
            <option value={UpdateRebootPolicy.NEVER}>Never</option>
            <option value={UpdateRebootPolicy.IF_REQUIRED}>If required</option>
          </select>
        </label>
        <label>
          Fallback timezone
          <input value={form.timezone} onInput={(e) => { edit({ timezone: e.currentTarget.value }); }} />
        </label>
        <label>
          Days a security Update may stay pending before the Endpoint is Behind
          <input inputMode="numeric" value={form.behindDays} onInput={(e) => { edit({ behindDays: e.currentTarget.value }); }} />
        </label>
        <label>
          Missed Update windows in a row that make an Endpoint Behind
          <input inputMode="numeric" value={form.behindWindows} onInput={(e) => { edit({ behindWindows: e.currentTarget.value }); }} />
        </label>
        <label>
          Days before the Update list is stale
          <input inputMode="numeric" value={form.staleDays} onInput={(e) => { edit({ staleDays: e.currentTarget.value }); }} />
        </label>
        <button type="submit" disabled={!loaded}>
          Save
        </button>
        {invalid && (
          <p class="error" role="alert">
            {POLICY_DAYS_ERROR}
          </p>
        )}
        {error && (
          <p class="error" role="alert">
            {error}
          </p>
        )}
        {done && <p role="status">Update policy saved.</p>}
      </form>
    </section>
  );
}

function AlertSettings({ environment, saved, failed }: { environment: Environment; saved: () => void; failed: (e: unknown) => void }) {
  const [threshold, setThreshold] = useState(environment.offlineThresholdMinutes.toString());
  const [percents, setPercents] = useState({
    cpu: environment.cpuThresholdPercent.toString(),
    memory: environment.memoryThresholdPercent.toString(),
    disk: environment.diskThresholdPercent.toString(),
  });
  const [badPercent, setBadPercent] = useState(false);
  const [services, setServices] = useState(environment.watchedServices.join("\n"));
  const [recipients, setRecipients] = useState(
    environment.alertRecipients.map(({ username, dashboard, email }) => ({ username, dashboard, email })),
  );
  const [operators, setOperators] = useState<OperatorInfo[]>([]);
  const [emailEnabled, setEmailEnabled] = useState(false);
  const [invalid, setInvalid] = useState(false);

  useEffect(() => {
    api
      .whoAmI({})
      .then((r) => {
        setEmailEnabled(r.emailEnabled);
      })
      .catch(failed);
    api
      .listOperators({})
      .then((r) => {
        setOperators(r.operators);
      })
      .catch(failed);
  }, []);

  const offered = operators.filter((o) => (o.isAdmin || o.environmentIds.includes(environment.id)) && !recipients.some((r) => r.username === o.username));
  const noChannel = recipients.some((r) => !r.dashboard && !r.email);
  const setChannel = (username: string, channel: "dashboard" | "email", on: boolean) => {
    setRecipients(recipients.map((r) => (r.username === username ? { ...r, [channel]: on } : r)));
  };
  const save = (e: Event) => {
    e.preventDefault();
    const offlineThresholdMinutes = thresholdMinutes(threshold);
    const cpuThresholdPercent = thresholdPercent(percents.cpu);
    const memoryThresholdPercent = thresholdPercent(percents.memory);
    const diskThresholdPercent = thresholdPercent(percents.disk);
    const percentsBad = cpuThresholdPercent === undefined || memoryThresholdPercent === undefined || diskThresholdPercent === undefined;
    setInvalid(offlineThresholdMinutes === undefined);
    setBadPercent(percentsBad);
    if (offlineThresholdMinutes === undefined || percentsBad || noChannel) return;
    api
      .setEnvironmentAlertSettings({
        environmentId: environment.id,
        offlineThresholdMinutes,
        cpuThresholdPercent,
        memoryThresholdPercent,
        diskThresholdPercent,
        watchedServices: { names: services.split(/[\s,]+/).filter(Boolean) },
        alertRecipients: recipients,
      })
      .then(saved)
      .catch(failed);
  };
  return (
    <section>
      <div class="toolbar">
        <h3>Alerts for {environment.name}</h3>
      </div>
      <form onSubmit={save}>
        <label>
          Offline threshold (minutes){" "}
          <input
            inputMode="numeric"
            value={threshold}
            onInput={(e) => {
              setThreshold(e.currentTarget.value);
            }}
          />
        </label>
        <fieldset>
          <legend>Resource thresholds (%, 0 for off)</legend>
          {(
            [
              ["cpu", "CPU (15-minute average)"],
              ["memory", "Memory (15-minute average)"],
              ["disk", "Disk (fullest disk)"],
            ] as const
          ).map(([key, label]) => (
            <label key={key}>
              {label}{" "}
              <input
                inputMode="numeric"
                size={3}
                value={percents[key]}
                onInput={(e) => {
                  setPercents({ ...percents, [key]: e.currentTarget.value });
                }}
              />
            </label>
          ))}
        </fieldset>
        <label>
          Watched services (systemd units on Linux, Windows services, launchd jobs on macOS; separated by commas or new lines)
          <textarea
            rows={3}
            value={services}
            onInput={(e) => {
              setServices(e.currentTarget.value);
            }}
          />
        </label>
        {badPercent && (
          <p class="error" role="alert">
            {PERCENT_ERROR}
          </p>
        )}
        {noChannel && (
          <p class="error" role="alert">
            Each recipient needs Dashboard, Email or both.
          </p>
        )}
        {invalid && (
          <p class="error" role="alert">
            {THRESHOLD_ERROR}
          </p>
        )}
        <h4>Recipients</h4>
        {recipients.length === 0 && <p class="muted">No recipients.</p>}
        <ul>
          {recipients.map((r) => {
            const address = operators.find((o) => o.username === r.username)?.email;
            return (
              <li key={r.username}>
                {r.username}{" "}
                <label>
                  <input
                    type="checkbox"
                    checked={r.dashboard}
                    onChange={(e) => {
                      setChannel(r.username, "dashboard", e.currentTarget.checked);
                    }}
                  />{" "}
                  Dashboard
                </label>{" "}
                <label>
                  <input
                    type="checkbox"
                    checked={r.email}
                    disabled={!emailEnabled}
                    onChange={(e) => {
                      setChannel(r.username, "email", e.currentTarget.checked);
                    }}
                  />{" "}
                  Email
                </label>{" "}
                <button
                  type="button"
                  aria-label={`Remove ${r.username}`}
                  onClick={() => {
                    setRecipients(recipients.filter((x) => x.username !== r.username));
                  }}
                >
                  Remove
                </button>
                {r.email && operators.length > 0 && !address && <span class="muted"> No email address: will not receive email</span>}
              </li>
            );
          })}
        </ul>
        {!emailEnabled && <p class="muted">Email is off: the Server has no SMTP settings.</p>}
        {offered.length > 0 && (
          <select
            aria-label="Add recipient"
            value=""
            onChange={(e) => {
              setRecipients([...recipients, { username: e.currentTarget.value, dashboard: true, email: false }]);
            }}
          >
            <option value="">Add recipient…</option>
            {offered.map((o) => (
              <option key={o.username} value={o.username}>
                {o.username}
              </option>
            ))}
          </select>
        )}
        <button type="submit" disabled={noChannel}>
          Save
        </button>
      </form>
    </section>
  );
}

function tokenState(t: PairingToken): string {
  if (t.revoked) return "Revoked";
  if (t.expiresAt && timestampDate(t.expiresAt).getTime() < Date.now()) return "Expired";
  return "Active";
}

function Webhooks({ environment, failed }: { environment: Environment; failed: (e: unknown) => void }) {
  const [webhooks, setWebhooks] = useState<EnvironmentWebhook[] | undefined>(undefined);
  const [url, setUrl] = useState("");
  const [format, setFormat] = useState("slack");
  const [secret, setSecret] = useState(""); // Shown once; component state only.
  const [status, setStatus] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  const load = () => {
    api
      .listEnvironmentWebhooks({ environmentId: environment.id })
      .then((r) => {
        setWebhooks(r.webhooks);
      })
      .catch(fail);
  };
  const fail = (e: unknown) => {
    if (needsLogin(e)) failed(e);
    else setError(message(e));
  };
  useEffect(load, [environment.id]);

  // Runs one call with the stale status and error cleared and the buttons disabled.
  const run = (call: Promise<unknown>) => {
    setBusy(true);
    setStatus("");
    setError("");
    return call.catch(fail).finally(() => {
      setBusy(false);
    });
  };

  const add = (e: Event) => {
    e.preventDefault();
    setSecret("");
    void run(
      api.addEnvironmentWebhook({ environmentId: environment.id, url, format }).then((w) => {
        setUrl("");
        if (w.secret) setSecret(w.secret);
        else setStatus(`Webhook added for ${w.host}.`);
        load();
      }),
    );
  };

  const remove = (w: EnvironmentWebhook) => {
    if (!confirm(`Remove the ${w.format} webhook for ${w.host}?`)) return;
    void run(api.removeEnvironmentWebhook({ environmentId: environment.id, id: w.id }).then(load));
  };

  const test = (w: EnvironmentWebhook) => {
    void run(
      api.testEnvironmentWebhook({ environmentId: environment.id, id: w.id }).then(() => {
        setStatus(`Test post sent to ${w.host}.`);
      }),
    );
  };

  return (
    <section>
      <h3>Webhooks for {environment.name}</h3>
      <form class="inline" onSubmit={add}>
        <input
          type="url"
          placeholder="https://"
          aria-label="Webhook URL"
          value={url}
          onInput={(e) => {
            setUrl(e.currentTarget.value);
          }}
        />
        <select
          aria-label="Format"
          value={format}
          onChange={(e) => {
            setFormat(e.currentTarget.value);
          }}
        >
          <option value="slack">slack</option>
          <option value="teams">teams</option>
          <option value="json">json</option>
        </select>
        <button type="submit" disabled={busy}>
          Add webhook
        </button>
      </form>
      {error && (
        <p class="error" role="alert">
          {error}
        </p>
      )}
      {status && <p role="status">{status}</p>}
      {secret && (
        <div class="notice" role="status">
          <p>
            <strong>Copy the signing secret now: it is shown only once and will not be shown again.</strong>
          </p>
          <pre>{secret}</pre>
          <p>
            <button
              onClick={() => {
                setSecret("");
              }}
            >
              Done
            </button>
          </p>
        </div>
      )}
      {webhooks === undefined ? (
        <p class="muted">Loading…</p>
      ) : webhooks.length === 0 ? (
        <p class="muted">No webhooks yet for this Environment.</p>
      ) : (
        <div class="scroll">
          <table>
            <thead>
              <tr>
                <th>Format</th>
                <th>Host</th>
                <th>Created</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {webhooks.map((w) => (
                <tr key={w.id}>
                  <td>{w.format}</td>
                  <td class="cmdline">{w.host}</td>
                  <td>{when(w.createdAt)}</td>
                  <td>
                    <button
                      disabled={busy}
                      onClick={() => {
                        test(w);
                      }}
                    >
                      Test
                    </button>{" "}
                    <button
                      disabled={busy}
                      onClick={() => {
                        remove(w);
                      }}
                    >
                      Remove
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}

function PairingTokens({ environment, failed }: { environment: Environment; failed: (e: unknown) => void }) {
  const [tokens, setTokens] = useState<PairingToken[] | undefined>(undefined);
  const [expiry, setExpiry] = useState(0);
  const [created, setCreated] = useState<CreatePairingTokenResponse | undefined>(undefined);
  const [busy, setBusy] = useState(false);

  const load = () => {
    all(async (pageToken) => {
      const r = await api.listPairingTokens({ environmentId: environment.id, pageToken });
      return { items: r.pairingTokens, next: r.nextPageToken };
    })
      .then((list) => {
        setTokens(list.reverse()); // Newest first.
      })
      .catch(failed);
  };
  useEffect(load, [environment.id]);

  const create = () => {
    setBusy(true);
    api
      .createPairingToken({ environmentId: environment.id, ttl: expiry ? { seconds: BigInt(expiry) } : undefined })
      .then((r) => {
        setCreated(r);
        load();
      })
      .catch(failed)
      .finally(() => {
        setBusy(false);
      });
  };

  const revoke = (id: string) => {
    if (!confirm("Revoke this Pairing Token? Agents can no longer pair with it.")) return;
    api.revokePairingToken({ id }).then(load).catch(failed);
  };

  return (
    <section>
      <div class="toolbar">
        <h3>Pairing Tokens for {environment.name}</h3>
        <div class="actions">
          <label>
            Expires{" "}
            <select
              value={expiry}
              onChange={(e) => {
                setExpiry(Number(e.currentTarget.value));
              }}
            >
              {EXPIRIES.map(([secs, label]) => (
                <option key={secs} value={secs}>
                  {label}
                </option>
              ))}
            </select>
          </label>
          <button onClick={create} disabled={busy}>
            Create Pairing Token
          </button>
        </div>
      </div>
      {created && (
        <InstallCommands
          created={created}
          onDismiss={() => {
            setCreated(undefined);
          }}
        />
      )}
      {tokens === undefined ? (
        <p class="muted">Loading…</p>
      ) : tokens.length === 0 ? (
        <p class="muted">No Pairing Tokens for this Environment.</p>
      ) : (
        <table>
          <thead>
            <tr>
              <th>Id</th>
              <th>Created</th>
              <th>Expires</th>
              <th>Status</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {tokens.map((t) => {
              const state = tokenState(t);
              return (
                <tr key={t.id}>
                  <td class="cmdline">{t.id}</td>
                  <td>{when(t.createdAt)}</td>
                  <td>{when(t.expiresAt)}</td>
                  <td>
                    <span class={state === "Active" ? "badge online" : state === "Revoked" ? "badge revoked" : "badge offline"}>{state}</span>
                  </td>
                  <td>
                    {state === "Active" && (
                      <button
                        onClick={() => {
                          revoke(t.id);
                        }}
                      >
                        Revoke
                      </button>
                    )}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      )}
    </section>
  );
}

function InstallCommands({ created, onDismiss }: { created: CreatePairingTokenResponse; onDismiss: () => void }) {
  const pair = `pair ${created.secret} --server ${created.agentAddress} --ca-fingerprint ${created.caFingerprintSha256} --install-service`;
  const commands: [string, string][] = [
    ["Linux / macOS", `curl --proto '=https' --tlsv1.2 -LsSf ${RELEASES}/valencermm-agent-installer.sh | sh && sudo ~/.cargo/bin/valencermm-agent ${pair}`],
    [
      "Windows (admin PowerShell)",
      `[Net.ServicePointManager]::SecurityProtocol = 'Tls12'; irm ${RELEASES}/valencermm-agent-installer.ps1 | iex; & "$env:USERPROFILE\\.cargo\\bin\\valencermm-agent.exe" ${pair}`,
    ],
  ];
  const windowsNote = "The Agent is installed under %ProgramFiles%\\ValenceRMM; the .cargo\\bin copy is only the installer's first run.";
  return (
    <div class="notice" role="status">
      <p>
        <strong>Copy an install command now: the secret is shown only once.</strong>
      </p>
      {commands.map(([label, cmd]) => (
        <div key={label}>
          <h4>{label}</h4>
          {label.startsWith("Windows") && <p class="muted">{windowsNote}</p>}
          <pre>{cmd}</pre>
          <button
            onClick={() => {
              void navigator.clipboard.writeText(cmd);
            }}
          >
            Copy
          </button>
        </div>
      ))}
      <p>
        <button onClick={onDismiss}>Done</button>
      </p>
    </div>
  );
}

/** An email address with an Edit button; saving calls onSaved so the parent can reload. */
function EmailEditor({ username, email, onSaved, onSessionEnded, onStart, clearSignal }: { username: string; email: string; onSaved: () => void; onSessionEnded: () => void; onStart: () => void; clearSignal: number }) {
  const [editing, setEditing] = useState(false);
  const [value, setValue] = useState(email);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const failed = failHandler(onSessionEnded, setError);
  useLayoutEffect(() => {
    setError("");
  }, [clearSignal]);

  const save = (e: Event) => {
    e.preventDefault();
    onStart();
    setBusy(true);
    api
      .setOperatorEmail({ username, email: value })
      .then(() => {
        setEditing(false);
        onSaved();
      })
      .catch(failed)
      .finally(() => {
        setBusy(false);
      });
  };

  if (!editing) {
    return (
      <>
        {email}{" "}
        <button
          aria-label={`Edit email address of ${username}`}
          onClick={() => {
            setValue(email);
            setEditing(true);
          }}
        >
          Edit
        </button>
      </>
    );
  }
  return (
    <form class="inline" onSubmit={save}>
      <input
        type="email"
        aria-label={`Email address of ${username}`}
        value={value}
        onInput={(e) => {
          setValue(e.currentTarget.value);
        }}
        required
      />{" "}
      <button type="submit" disabled={busy}>
        {busy ? "Saving…" : "Save"}
      </button>{" "}
      <button
        type="button"
        onClick={() => {
          setEditing(false);
          setError("");
        }}
      >
        Cancel
      </button>
      {error && (
        <p class="error" role="alert">
          {error}
        </p>
      )}
    </form>
  );
}

/** A Reset password button per Operator; opens an inline form. A successful reset calls onReset. */
function ResetPassword({ username, isSelf, onReset, onSessionEnded, onStart, clearSignal }: { username: string; isSelf: boolean; onReset: () => void; onSessionEnded: () => void; onStart: () => void; clearSignal: number }) {
  const [open, setOpen] = useState(false);
  const [value, setValue] = useState("");
  const [shown, setShown] = useState(false);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const failed = failHandler(onSessionEnded, setError);
  useLayoutEffect(() => {
    setError("");
  }, [clearSignal]);

  const close = () => {
    setOpen(false);
    setValue("");
    setShown(false);
    setError("");
  };
  const submit = (e: Event) => {
    e.preventDefault();
    onStart();
    setBusy(true);
    api
      .resetPassword({ username, newPassword: value })
      .then(() => {
        if (isSelf) {
          onSessionEnded();
        } else {
          close();
          onReset();
        }
      })
      .catch(failed)
      .finally(() => {
        setBusy(false);
      });
  };

  if (!open) {
    return (
      <button
        aria-label={`Reset password of ${username}`}
        onClick={() => {
          setOpen(true);
        }}
      >
        Reset password
      </button>
    );
  }
  return (
    <form class="inline" onSubmit={submit}>
      {isSelf && <p role="status">This is your own account: you will be signed out after the reset.</p>}
      <label>
        New password for {username} (at least 12 characters)
        <input
          {...(shown ? { type: "text" as const } : { type: "password" as const })}
          autocomplete="new-password"
          minLength={12}
          value={value}
          onInput={(e) => {
            setValue(e.currentTarget.value);
          }}
          required
        />
      </label>
      <label class="check">
        <input
          type="checkbox"
          checked={shown}
          onChange={(e) => {
            setShown(e.currentTarget.checked);
          }}
        />
        Show
      </label>
      <button type="submit" disabled={busy}>
        {busy ? "Resetting…" : "Reset"}
      </button>{" "}
      <button type="button" onClick={close}>
        Cancel
      </button>
      {error && (
        <p class="error" role="alert">
          {error}
        </p>
      )}
    </form>
  );
}

export function Operators({ isAdmin, tab: wanted, onSessionEnded }: { isAdmin: boolean; tab?: string; onSessionEnded: () => void }) {
  // Non-Admins, and an unknown tab, get Your account.
  const tab = isAdmin && wanted === "operators" ? "operators" : "account";
  const [username, setUsername] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [shown, setShown] = useState(false); // Instead of a confirm field: the Operator can check for typos.
  const [error, setError] = useState("");
  const [added, setAdded] = useState("");
  const [busy, setBusy] = useState(false);
  const [operators, setOperators] = useState<OperatorInfo[] | undefined>(undefined);
  const [me, setMe] = useState<{ username: string; email: string } | undefined>(undefined);
  const [current, setCurrent] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [changeError, setChangeError] = useState("");
  const [changed, setChanged] = useState(false);
  const [changing, setChanging] = useState(false);
  const [resetDone, setResetDone] = useState("");
  const [toggled, setToggled] = useState("");
  const [toggleError, setToggleError] = useState("");
  const [toggling, setToggling] = useState("");
  const [clearSignal, setClearSignal] = useState(0); // Bumped so the child forms clear their own errors.
  const failed = failHandler(onSessionEnded, setError);

  const clearMessages = () => {
    setError("");
    setAdded("");
    setChangeError("");
    setChanged(false);
    setResetDone("");
    setToggled("");
    setToggleError("");
    setClearSignal((n) => n + 1);
  };

  const load = () => {
    api
      .whoAmI({})
      .then((r) => {
        setMe({ username: r.username, email: r.email ?? "" });
      })
      .catch(failed);
    if (isAdmin) {
      api
        .listOperators({})
        .then((r) => {
          setOperators(r.operators);
        })
        .catch(failed);
    }
  };
  useEffect(load, [isAdmin]);

  const changePassword = (e: Event) => {
    e.preventDefault();
    clearMessages();
    if (confirm !== newPassword) {
      setChangeError("New passwords do not match.");
      return;
    }
    setChanging(true);
    api
      .changePassword({ currentPassword: current, newPassword })
      .then(() => {
        setCurrent("");
        setNewPassword("");
        setConfirm("");
        setChanged(true);
      })
      .catch(failHandler(onSessionEnded, setChangeError))
      .finally(() => {
        setChanging(false);
      });
  };

  const toggle = (o: OperatorInfo) => {
    if (!o.disabled && !window.confirm(`Disable ${o.username}? They will be signed out and unable to sign in.`)) return;
    clearMessages();
    setToggling(o.username);
    (o.disabled ? api.enableOperator({ username: o.username }) : api.disableOperator({ username: o.username }))
      .then(() => {
        if (!o.disabled && o.username === me?.username) {
          onSessionEnded();
          return;
        }
        setToggled(`${o.disabled ? "Enabled" : "Disabled"} ${o.username}.`);
        load();
      })
      .catch(failHandler(onSessionEnded, setToggleError))
      .finally(() => {
        setToggling("");
      });
  };

  const submit = (e: Event) => {
    e.preventDefault();
    clearMessages();
    setBusy(true);
    api
      .addOperator({ username, password, email })
      .then(() => {
        setAdded(username);
        setUsername("");
        setEmail("");
        setPassword("");
        setShown(false);
        load();
      })
      .catch(failed)
      .finally(() => {
        setBusy(false);
      });
  };

  return (
    <main>
      {isAdmin && <Tabs tabs={OPERATOR_TABS} current={tab} href={(key) => `#/operators/${key}`} />}
      {(!isAdmin || tab === "account") && (
        <>
      <h2>Your email address</h2>
      {me && <EmailEditor key={me.email} username={me.username} email={me.email} onSaved={load} onSessionEnded={onSessionEnded} onStart={clearMessages} clearSignal={clearSignal} />}
      <h2>Change your password</h2>
      <form class="stack" onSubmit={changePassword}>
          <label>
            Current password
            <input
              type="password"
              autocomplete="current-password"
              value={current}
              onInput={(e) => {
                setCurrent(e.currentTarget.value);
              }}
              required
            />
          </label>
          <label>
            New password (at least 12 characters)
            <input
              type="password"
              autocomplete="new-password"
              minLength={12}
              value={newPassword}
              onInput={(e) => {
                setNewPassword(e.currentTarget.value);
              }}
              required
            />
          </label>
          <label>
            Confirm new password
            <input
              type="password"
              autocomplete="new-password"
              value={confirm}
              onInput={(e) => {
                setConfirm(e.currentTarget.value);
              }}
              required
            />
          </label>
        <button type="submit" disabled={changing}>
          {changing ? "Changing…" : "Change password"}
        </button>
        {changeError && (
          <p class="error" role="alert">
            {changeError}
          </p>
        )}
        {changed && <p role="status">Password changed. Your other sign-in sessions were ended.</p>}
      </form>
        </>
      )}
      {isAdmin && tab === "operators" && (
        <>
          <h2>Operators</h2>
          {resetDone && <p role="status">Password reset for {resetDone}.</p>}
          {toggled && <p role="status">{toggled}</p>}
          {toggleError && (
            <p class="error" role="alert">
              {toggleError}
            </p>
          )}
          {operators && (
            <div class="scroll">
            <table>
              <thead>
                <tr>
                  <th>Username</th>
                  <th>Email</th>
                  <th>Admin</th>
                  <th>Status</th>
                  <th>Password</th>
                  <th>Access</th>
                </tr>
              </thead>
              <tbody>
                {operators.map((o) => (
                  <tr key={o.username}>
                    <td>{o.username}</td>
                    <td>
                      <EmailEditor key={o.email ?? ""} username={o.username} email={o.email ?? ""} onSaved={load} onSessionEnded={onSessionEnded} onStart={clearMessages} clearSignal={clearSignal} />
                    </td>
                    <td>{o.isAdmin ? "Yes" : ""}</td>
                    <td>{o.disabled ? "Disabled" : "Active"}</td>
                    <td>
                      <ResetPassword
                        username={o.username}
                        isSelf={o.username === me?.username}
                        onReset={() => {
                          setResetDone(o.username);
                        }}
                        onSessionEnded={onSessionEnded}
                        onStart={clearMessages}
                        clearSignal={clearSignal}
                      />
                    </td>
                    <td>
                      <button
                        type="button"
                        aria-label={`${o.disabled ? "Enable" : "Disable"} ${o.username}`}
                        disabled={toggling === o.username}
                        onClick={() => {
                          toggle(o);
                        }}
                      >
                        {o.disabled ? "Enable" : "Disable"}
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
            </div>
          )}
        </>
      )}
      {isAdmin && tab === "operators" && <h2>Add an Operator</h2>}
      {isAdmin && tab === "operators" && (
        <form class="stack" onSubmit={submit}>
          <label>
            Username
            <input
              autocomplete="off"
              value={username}
              onInput={(e) => {
                setUsername(e.currentTarget.value);
              }}
              required
            />
          </label>
          <label>
            Email address
            <input
              type="email"
              autocomplete="off"
              value={email}
              onInput={(e) => {
                setEmail(e.currentTarget.value);
              }}
              required
            />
          </label>
          <label>
            Password (at least 12 characters)
            <input
              {...(shown ? { type: "text" as const } : { type: "password" as const })}
              autocomplete="new-password"
              minLength={12}
              value={password}
              onInput={(e) => {
                setPassword(e.currentTarget.value);
              }}
              required
            />
          </label>
          <label class="check">
            <input
              type="checkbox"
              checked={shown}
              onChange={(e) => {
                setShown(e.currentTarget.checked);
              }}
            />
            Show password
          </label>
          {error && <p class="error" role="alert">{error}</p>}
          {added && <p role="status">Added Operator {added}.</p>}
          <button type="submit" disabled={busy}>
            {busy ? "Adding…" : "Add Operator"}
          </button>
        </form>
      )}
    </main>
  );
}
