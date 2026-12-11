# Notifications

How people hear about Alerts: in the web UI, by email, and by webhook. What opens an Alert is in [Monitoring and Alerts](monitoring-and-alerts.md).

## Recipients

Each Environment has a list of recipients: Operators who are told about its Alerts. For each recipient an Admin picks the channels:

- **Dashboard:** a Notification in the web UI.
- **Email:** a digest email. This needs the Server's SMTP settings ([deploy.md](../deploy.md#email-notifications-optional)) and the Operator's email address.

**Web UI (Admins):** the Environment's **Alerts** tab, under **Recipients**. Recipients without an email address, or a Server without SMTP, are flagged there. Recipients are set in the web UI only.

Only Operators who can access the Environment are notified. Disabled Operators get nothing.

## Read Notifications

**Web UI:** the bell in the top bar shows the unread count and links to **Notifications**. Each row has **Mark read**; **Mark all read** clears them all. Notifications are kept for 30 days.

**CLI:**

```sh
valencermm notification list        # unread first
valencermm notification read <id>
valencermm notification read --all
```

## Your email address

Set it on **Operators** → **Your account** → **Your email address**, or:

```sh
valencermm operator email <your-username> you@example.com
```

Admins can set anyone's address the same way.

## Webhooks

An Environment's webhooks receive a digest after each check run that opened or resolved Alerts there, to Slack, Microsoft Teams, or any HTTPS endpoint as signed JSON. Failed posts are retried for 24 hours. Webhooks need the Server's `--public-url` (`VALENCERMM_PUBLIC_URL`) for the links in each post, and the URL must be `https`.

Admins manage them.

**Web UI:** the Environment's **Webhooks** tab: paste the URL, pick **slack**, **teams** or **json**, and add it. Copy the signing secret then: it is shown only once.

**CLI:**

```sh
valencermm env webhook add "Home" --url https://hooks.slack.com/services/... --format slack
valencermm env webhook list "Home"    # never shows the URL
valencermm env webhook test "Home" <id>
valencermm env webhook rm "Home" <id>
```

### Verifying `json` posts

A `json` post carries the header `X-ValenceRMM-Signature: sha256=<hex>`, where `<hex>` is the HMAC-SHA256 of the raw request body keyed with the webhook's secret. Compute it yourself and compare in constant time before trusting the post. The signature has no timestamp, so also ignore digests you have already processed.

By default the Server refuses to post to private, loopback and link-local addresses. For a lab, the Server's `--webhook-allow-private-addresses` (`VALENCERMM_WEBHOOK_ALLOW_PRIVATE_ADDRESSES`) lifts that; `https` is still required.
