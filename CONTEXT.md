# ValenceRMM

Remote monitoring and management: a central service observes and acts on many managed machines through software installed on each.

## Language

**Endpoint**:
A managed machine (Windows, Linux or macOS) known to the Server.
_Avoid_: Host, device, node

**Agent**:
The ValenceRMM software installed and running on an Endpoint.
_Avoid_: Client

**Server**:
The central ValenceRMM management service that Agents connect to.
_Avoid_: Backend, master

**Operator**:
A human who uses the Server to observe and act on Endpoints. Has an email address (so the Server can email Notifications). Belongs to the Administrator group or not, and to zero or more Environments.
_Avoid_: User, admin

**Administrator group (Admin group)**:
The built-in group of Operators who access every Environment and manage Operators, Environments and membership. The first Operator is an Admin; the last Admin can't be removed.
_Avoid_: Root, superuser

**Environment**:
A named group of Endpoints, such as a customer or site, on a single Server. An access boundary: Administrators access every Environment; other Operators only the ones they belong to. May have an optional free-text owner (the customer or site it belongs to), which is a label only and is visible and editable only to those who can access the Environment. An Admin can delete one only when it has no Endpoints; its Notifications outlive it.
_Avoid_: Tenant, organization, group

**Pairing**:
Associating a new Endpoint with an Environment by installing the Agent from an Environment-specific link.
_Avoid_: Enrollment, onboarding

**Session**:
One Agent's live connection to the Server, from its hello until disconnect. A newer Session for the same Agent replaces the old one.
_Avoid_: Connection, stream

**Online**:
The state of an Endpoint whose Agent has a live Session with recent heartbeats.
_Avoid_: Connected, up

**Command**:
An Operator's request to run something on an Endpoint, ending in a result. Commands started together on an Environment share a batch id; Offline and Revoked Endpoints are skipped, never queued.
_Avoid_: Job, task, action

**Script**:
A named interpreter, body and timeout saved on the Server, global to all Environments, that an Operator can run as a Command by name. Only Admins write Scripts; every Operator can read them, so they must not hold secrets. Commands record the Script's name, not a link, so deleting a Script keeps them.
_Avoid_: Snippet, macro, playbook, template

**Sample**:
One point-in-time Monitoring measurement from an Endpoint.
_Avoid_: Metric, datapoint, reading

**Pairing Token**:
A reusable, expiring secret tied to one Environment that authorizes Pairing. Operators can revoke it.
_Avoid_: Enrollment key, invite

**Alert**:
A condition on an Endpoint that needs an Operator's attention, of one kind: offline (Offline past its threshold, resolved when it is Online again), behind (the Endpoint is Behind on Updates, resolved when it is Compliant again) not back after reboot (an Update Install rebooted it and it did not return within 30 minutes, resolved when it does or is Online again; it supersedes the Endpoint's open offline Alert, which is resolved without a back online Notification, no offline Alert opens while it is open, and each Update Install gets at most one), or one of the resource kinds judged from Samples against the Environment's percent thresholds (default 90, 0 turns a kind off): high CPU and high memory (the average over the last 15 minutes, needing at least 10 Samples) and disk almost full (the fullest disk in the latest Sample, sized from the Inventory); or service down (a service (a systemd unit on Linux, a Windows service, a launchd system job on macOS) on the Endpoint's watch list, which is the Environment's list plus the Endpoint's own additions minus its exclusions (an exclusion wins; applied when the Agent reconnects), that the Agent reports not running in 2 consecutive Samples, resolved when it runs again or comes off the list; a service that is not found opens nothing; one Alert per Endpoint and service, the service name is its detail); each resolves once its value is 5 points under the threshold, and without recent Samples it stays as it is. At most one of each kind (per service, for service down) is open per Endpoint, so one outage is one Alert. Has a severity (informational, warning or error; offline, behind and resource Alerts are warnings, not back after reboot is an error). An Operator can snooze an open Alert for 12 hours (it leaves the unhandled count, not the Alert), resolve it by hand (the Endpoint then gets no new Alert until it has been seen Online), and attach action notes: short one-line comments on what was done.
_Avoid_: Incident, alarm

**Notification**:
A message to one Operator through one channel (the web UI, email, or both, chosen per recipient) about an Alert of any kind opening or resolving: went offline, back online, went behind, no longer behind, not back after reboot, back after reboot, or back without rebooting (these three name the Endpoint and when its Update Install finished), high CPU, CPU back to normal, high memory, memory back to normal, disk almost full, or disk back to normal (these six carry what was measured), service down or service back up (these two name the service). Operators in the Environment's recipient list who can access it each get their own; email batches one check's changes in an Environment into a single digest. An Environment's webhooks (Slack, Teams or generic JSON) also get one post per check run's digest, whatever its recipients' channels.
_Avoid_: Alert (that is the condition, not the message)

**Revoked**:
The state of an Endpoint whose Agent is no longer allowed to open a Session.
_Avoid_: Disabled, banned, blocked

**Disabled**:
The state of an Operator who is not allowed to sign in: sign-in is refused and their sign-in sessions have ended. They get no Notifications or email. Reversible by enabling.
_Avoid_: Revoked (Endpoints use Revoked), deleted, banned

**Update**:
One pending operating-system update on an Endpoint (a Linux package upgrade or a Windows update), which may be a security Update. Patch management is the feature that shows and installs them.
_Avoid_: Patch, package

**Check now**:
An Operator's request that an Online Endpoint refresh its package metadata and re-check for Updates at once, instead of waiting for the next periodic check. Not a Command: it is refused when the Endpoint is Offline and never queued, and a failed check keeps the previous list.
_Avoid_: Scan, refresh job

**Update Install**:
An Operator's request to install Updates on one Endpoint, ending in a result per Update. Runs apart from the Agent so it outlives an Agent restart, and is never killed. Installing across an Environment creates one Update Install per Endpoint. Has a reboot policy (never; if required, which reboots only when the Endpoint reports a reboot is required; or always, which reboots after every finished install) and, beside its result, a reboot state.
_Avoid_: Patch job, deployment

**Reboot state**:
What happened about rebooting after an Update Install's result: not needed, unknown (the Endpoint could not tell whether a reboot was required), rebooting (the Agent runs `shutdown -r +1`, or `shutdown /r /t 60` on Windows, after the Server stored the result), back (seen again with a later boot time), not back (not seen again within 30 minutes) reboot failed (the reboot did not happen) or reboot deferred (a scheduled Update Install's result arrived after its Update window closed, so the Server told the Agent not to reboot; the Endpoint keeps its reboot required flag). The Update Install's result is final before the reboot.
_Avoid_: Reboot status

**Reboot required**:
The Endpoint's own report, after an Update Install, that it needs a reboot (yes, no or unknown). Shown on the Endpoint until it next reboots, whatever the reboot policy was.

**Update policy**:
The one rule per Environment for when Updates may be installed: whether it is on, the days of the week, a start time, a length in whole hours (1 to 8), which Updates (all or security only), a reboot policy (never or if required), a fallback timezone and the compliance thresholds: N days a security Update may stay pending, K scheduled windows missed in a row (a failed last scheduled run also makes an Endpoint Behind) and M days before the Update list counts as stale (each 1 to 3650; defaults 14, 2, 7). Every change is audited. While it is on, the Server starts one Update Install of the chosen Updates on each Online Linux or Windows Endpoint in each open Update window, and tries a busy Endpoint again later in the same window.

**Compliance state**:
Whether an Endpoint is up to date on Updates, computed by the Server from stored data: Compliant, Behind or Unknown. Behind has a reason: a non-held security Update has been pending longer than N days, or the Update list was last refreshed more than M days ago. Unknown when the Endpoint never reported a list, or its latest check failed and there is no reason. Held Updates do not count towards the first reason. The N days count from Behind since or, when the Endpoint was never clean, from the earliest first-seen time of its non-held pending security Updates. Not tracked for Revoked and macOS Endpoints.

**Behind since**:
When the Endpoint's latest known Update list last had no pending security Update; never if none has. The pending-too-long reason counts from it; when never, it counts from the `first_seen_at` of the oldest non-held pending security Update instead.

**Update window**:
One span of time allowed by an Update policy. It opens at the policy's start time on each chosen day in each Endpoint's own local time (its Inventory timezone, else the policy's fallback), lasts the policy's length in elapsed time, and belongs to the day it opened even across midnight. A start time skipped by a clock change opens at the first valid time after it; one that occurs twice opens at the first.

**Window rollup**:
The final counts, per Environment, of what happened in the scheduled runs of one Update window key: the local date the windows opened on and the policy's start time, so Endpoints in different timezones share one. It is stored once every run with that key has ended and none is pending, then never changes: succeeded, failed, interrupted, missed, missed (busy) and still in progress. Rollups and scheduled runs older than a year are deleted.

**Agent update**:
An Operator's request that an Online Endpoint's Agent replace itself with a release the Server hosts in its Agent releases folder (one binary per version and target). The Agent downloads it from the Server, checks it, swaps it in and restarts. Pending until the Endpoint says hello on the new version (succeeded), or failed when the Agent reports an error or 30 minutes pass. Never queued: Offline Endpoints, and Agents too old to update themselves, are skipped.
_Avoid_: Upgrade, self-update (as the general term)

**Audit entry**:
A record that an Operator (or the Update Policy sweep, as `policy`) successfully did something that changes an Environment or its Endpoints: run a Command, request an Update Install or an Agent update, add or remove a Hold, create or revoke a Pairing Token, Revoke or delete an Endpoint. It names the actor, the action, the Environment and the target, and keeps the details. Failed calls leave none. Entries are kept for a year, and Operators see only those of their own Environments.
_Avoid_: Audit trail, activity log, history

**Tag**:
A free-text label on an Endpoint, such as `db` or `kiosk`, for finding Endpoints; it changes nothing else. At most 32 characters (control, bidi and zero-width characters are refused) and at most 20 per Endpoint. Case-sensitive, kept as typed after trimming. Any Operator with access to the Endpoint's Environment can add or remove one.
_Avoid_: Label, group

**Hold**:
A rule that stops ValenceRMM installing matching Updates on an Environment's Endpoints or on one Endpoint, until it is removed or expires. An Update Install the Server requests skips the held Updates (each ends _held_) and the Updates that would pull in a held package (each ends _blocked by hold_); neither is a failure. An Endpoint whose Agent is too old to honour Holds is refused an Update Install while a Hold matches. An Operator can still install a held Update by name.
_Avoid_: Exclusion, deferral, pin

**Installed software**:
The packages (dpkg, rpm) or applications (Windows uninstall registry, macOS Applications) on an Endpoint, each with a name, version and, where the OS records them, publisher and architecture. Reported by the Agent apart from the Inventory, when it changes and when its Session starts; the Server keeps only the latest list.
_Avoid_: Programs, apps (as the general term)

**Inventory**:
The descriptive snapshot of an Endpoint: hardware, OS, network and update status. Contrast with a Sample, which is a point-in-time measurement.
_Avoid_: Endpoint Information, facts, specs
