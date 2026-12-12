# Monitoring and Alerts

What the Agent measures, the conditions that open an Alert, and how to handle one. Who gets told about Alerts is in [Notifications](notifications.md).

## Monitoring

Every 30 seconds the Agent sends a Sample: CPU, memory, disk and network use. The Server keeps raw Samples for 7 days and 5-minute averages for 90 days.

**Web UI:** the charts on the Endpoint's **Overview** tab, with a time range. **Processes** on the same tab fetches the live process list on demand (nothing is stored).

**CLI:**

```sh
valencermm samples web-01 --since 6h
valencermm ps web-01
```

## Watched services

A watched service is one the Agent reports on in each Sample: a systemd unit on Linux, a Windows service, or a launchd system job on macOS. An Endpoint watches its Environment's list, plus its own additions, minus its own exclusions.

- **Environment list (Admins):** the Environment's **Alerts** tab, or `valencermm env watch-services "Home" --watch-service nginx --watch-service postgresql`. `--clear-watch-services` empties it.
- **One Endpoint:** CLI only. `valencermm endpoint watch web-01 --add redis --exclude nginx` replaces that Endpoint's additions and exclusions; with no flags it clears them.

Changes apply when the Agent next reconnects. The Endpoint's **Overview** shows each watched service's state.

## What opens an Alert

| Kind | Opens when | Resolves when | Severity |
|---|---|---|---|
| offline | the Endpoint has been Offline longer than its threshold (default 15 minutes) | it is Online again | warning |
| behind | the Endpoint is Behind on Updates ([Compliance](patching.md#compliance)) | it is Compliant again | warning |
| not back after reboot | an Update Install rebooted it and it did not return within 30 minutes | it returns or is Online again | error |
| high CPU, high memory | the 15-minute average is at or over the threshold (default 90%, needs at least 10 Samples) | it is 5 points under | warning |
| disk almost full | the fullest disk in the latest Sample is at or over the threshold (default 90%) | it is 5 points under | warning |
| service down | a watched service is reported not running in 2 Samples in a row | it runs again or is no longer watched | warning |

There is at most one open Alert of each kind per Endpoint (per service, for service down), so one outage is one Alert.

**Thresholds:** an Admin sets the Environment's offline threshold (minutes) and resource thresholds (%) on its **Alerts** tab; 0 turns a resource kind off. One Endpoint can override the offline threshold on its own **Alerts** tab; an empty field means the Environment default. An Endpoint can also override each resource threshold (CPU, memory, disk): empty is the Environment's, 0 is off for this Endpoint, otherwise 50 to 99. The override wins both ways, so it can turn a kind on where the Environment's is 0. On the Endpoint's **Alerts** tab, the CPU, memory and disk fields show the Environment's value as a hint while empty. Type a percent and **Save** to override, or empty a field and **Save** to go back to the Environment's. Saving keeps **Alerts on** and the other fields as they are.

**CLI:** `valencermm endpoint alerts` shows an Endpoint's effective thresholds, each with its source (Endpoint or Environment), and sets or clears its overrides:

```sh
valencermm endpoint alerts web-01
valencermm endpoint alerts web-01 --cpu 85 --memory 0 --offline-minutes 30
valencermm endpoint alerts web-01 --clear cpu --clear offline
```

`--cpu`, `--memory` and `--disk` take 0 (off) or 50 to 99. `--clear` takes `offline`, `cpu`, `memory` or `disk`, and can't be combined with the flag for the same kind. Thresholds you don't mention stay as they were.

## Handle an Alert

**Web UI:** the bell in the top bar shows the count of unhandled Alerts and opens **Alerts Overview**. Filter by Environment, kind and severity, and tick **Include snoozed** or **Include resolved** to see those too. Select an Alert to:

- **Resolve** it by hand. An offline Alert resolved this way does not reopen until the Endpoint has been seen Online, and a behind Alert until the Endpoint has stopped being Behind.
- **Snooze 12 hours**: it leaves the unhandled count but stays open.
- **Add action**: a one-line note (up to 200 characters) on what you did. The latest shows as **Last action**.

**CLI:**

```sh
valencermm alert list --environment "Home" --kind service-down
valencermm alert list --include-resolved --include-snoozed
valencermm alert resolve <id>
valencermm alert snooze <id>
valencermm alert note <id> "Restarted nginx"
```
