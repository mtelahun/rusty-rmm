import { useEffect, useState } from "preact/hooks";
import { Interpreter } from "./gen/valencermm/common/v1/common_pb";
import { CommandStatus, type CommandRecord, type Endpoint, type Environment, type RunCommandBatchResponse } from "./gen/valencermm/operator/v1/operator_pb";
import { all, api, message, needsLogin } from "./api";
import { decoder, INTERPRETERS, outcome } from "./detail";

const STATUS_LABELS = new Map([
  [CommandStatus.DISPATCHED, "Dispatched"],
  [CommandStatus.COMPLETED, "Completed"],
  [CommandStatus.OUTCOME_UNKNOWN, "Outcome unknown"],
]);

function BatchView({ batch, again, failed }: { batch: RunCommandBatchResponse; again: () => void; failed: (e: unknown) => void }) {
  const [records, setRecords] = useState(new Map<string, CommandRecord>());
  const status = (id: string) => records.get(id)?.status ?? CommandStatus.DISPATCHED;
  const running = batch.commands.some((c) => status(c.commandId) === CommandStatus.DISPATCHED);

  useEffect(() => {
    if (!running) return;
    const timer = setInterval(() => {
      all(async (pageToken) => {
        const r = await api.listCommands({ batchId: batch.batchId, pageSize: 1000, pageToken });
        return { items: r.commands, next: r.nextPageToken };
      })
        .then((list) => {
          setRecords((old) => new Map([...old, ...list.map((c): [string, CommandRecord] => [c.id, c])]));
        })
        .catch(failed);
    }, 3000);
    return () => {
      clearInterval(timer);
    };
  }, [batch.batchId, running]);

  return (
    <div class="stack">
      <h4>Commands ({batch.commands.length})</h4>
      {batch.commands.length === 0 && <p class="muted">No Commands were started: every Endpoint was skipped.</p>}
      {batch.commands.map((c) => {
        const r = records.get(c.commandId);
        return (
          <details key={c.commandId} class="history">
            <summary>
              {c.endpointHostname} · <strong>{STATUS_LABELS.get(status(c.commandId))}</strong>
              {r?.result && ` · ${outcome(r)}`}
            </summary>
            {r?.result && (
              <>
                <h4>stdout</h4>
                <pre>{decoder.decode(r.result.stdout)}</pre>
                <h4>stderr</h4>
                <pre>{decoder.decode(r.result.stderr)}</pre>
                {r.result.truncated && <p class="muted">Output was truncated by the Agent.</p>}
              </>
            )}
          </details>
        );
      })}
      <h4>Skipped ({batch.skipped.length})</h4>
      {batch.skipped.length === 0 && <p class="muted">No Endpoints were skipped.</p>}
      {batch.skipped.map((s) => (
        <p key={s.endpointId}>
          {s.endpointHostname} · <span class="muted">{s.reason}</span>
        </p>
      ))}
      <div>
        <button type="button" onClick={again}>
          Run another
        </button>
      </div>
    </div>
  );
}

export function RunOnEnvironment({ environment, failed }: { environment: Environment; failed: (e: unknown) => void }) {
  const [endpoints, setEndpoints] = useState<Endpoint[] | undefined>(undefined);
  const [interpreter, setInterpreter] = useState(Interpreter.SH);
  const [timeout, setTimeoutSeconds] = useState(300);
  const [script, setScript] = useState("");
  const [chosenMode, setChosenMode] = useState(false);
  const [chosen, setChosen] = useState(new Set<string>());
  const [confirming, setConfirming] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [batch, setBatch] = useState<RunCommandBatchResponse | undefined>(undefined);

  useEffect(() => {
    all(async (pageToken) => {
      const r = await api.listEndpoints({ environmentId: environment.id, pageToken });
      return { items: r.endpoints, next: r.nextPageToken };
    })
      .then(setEndpoints)
      .catch(failed);
  }, [environment.id]);

  const count = chosenMode ? chosen.size : (endpoints?.length ?? 0);
  const interpreterLabel = INTERPRETERS.find(([v]) => v === interpreter)?.[1];

  const run = async () => {
    setBusy(true);
    try {
      setBatch(
        await api.runCommandBatch({
          environmentId: environment.id,
          endpointIds: chosenMode ? [...chosen] : [],
          interpreter,
          script,
          timeoutSeconds: timeout,
        }),
      );
    } catch (err) {
      if (needsLogin(err)) failed(err);
      else {
        setError(message(err));
        setConfirming(false);
      }
    } finally {
      setBusy(false);
    }
  };

  if (batch) {
    return (
      <section>
        <h3>Run on Environment</h3>
        <BatchView
          batch={batch}
          failed={failed}
          again={() => {
            setBatch(undefined);
            setConfirming(false);
            setScript("");
          }}
        />
      </section>
    );
  }

  return (
    <section>
      <h3>Run on Environment</h3>
      {error && (
        <p class="error" role="alert">
          {error}
        </p>
      )}
      {confirming ? (
        <div class="stack">
          <p>
            Run this script on {environment.name} ({interpreterLabel}), {chosenMode ? (count === 1 ? "the 1 chosen Endpoint" : `${count} chosen Endpoints`) : count === 1 ? "the 1 Endpoint" : `all ${count} Endpoints`}?
          </p>
          <p class="muted">Offline and Revoked Endpoints are skipped, never queued.</p>
          <div>
            <button type="button" class="danger" disabled={busy} onClick={() => void run()}>
              {busy ? "Running…" : "Run"}
            </button>{" "}
            <button
              type="button"
              disabled={busy}
              onClick={() => {
                setConfirming(false);
              }}
            >
              Cancel
            </button>
          </div>
        </div>
      ) : (
        <form
          class="command"
          onSubmit={(e) => {
            e.preventDefault();
            setError("");
            setConfirming(true);
          }}
        >
          <div class="toolbar">
            <label>
              Interpreter{" "}
              <select
                value={interpreter}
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
          <div class="toolbar">
            <label>
              <input
                type="radio"
                name={`mode-${environment.id}`}
                checked={!chosenMode}
                onChange={() => {
                  setChosenMode(false);
                }}
              />{" "}
              All Endpoints
            </label>
            <label>
              <input
                type="radio"
                name={`mode-${environment.id}`}
                checked={chosenMode}
                onChange={() => {
                  setChosenMode(true);
                }}
              />{" "}
              Choose Endpoints
            </label>
          </div>
          {endpoints === undefined ? (
            <p class="muted">Loading…</p>
          ) : endpoints.length === 0 ? (
            <p class="muted">This Environment has no Endpoints.</p>
          ) : (
            chosenMode && (
              <div class="stack">
                {endpoints.map((e) => (
                  <label key={e.id} class="check">
                    <input
                      type="checkbox"
                      checked={chosen.has(e.id)}
                      onChange={(ev) => {
                        const next = new Set(chosen);
                        if (ev.currentTarget.checked) next.add(e.id);
                        else next.delete(e.id);
                        setChosen(next);
                      }}
                    />{" "}
                    {e.hostname || <span class="muted">(not reported yet)</span>}{" "}
                    <span class={e.revoked ? "badge revoked" : e.online ? "badge online" : "badge offline"}>{e.revoked ? "Revoked" : e.online ? "Online" : "Offline"}</span>
                  </label>
                ))}
              </div>
            )
          )}
          <div>
            <button type="submit" disabled={count === 0}>
              Run…
            </button>
          </div>
        </form>
      )}
    </section>
  );
}
