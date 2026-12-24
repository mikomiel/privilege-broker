## Why

A deployer sets `PVE_BROKER_NOTIFY_WEBHOOK_FILE`, but the file is missing, unreadable or empty. The broker then starts without notifications, and requests expire because nobody sees them. A wrong file mode after a secret rotation is enough to cause this.

## What Changes

- **BREAKING**: The service does not start when the setting has a value and the file cannot be used. The error names the setting and the kind of problem. It does not name the path or the content.
- An unset or empty setting stays permitted. The service writes one visible log line that notifications are off.

This is the same rule as for the labels file and the monitoring token file.

## Capabilities

### Modified Capabilities

- `operator-notifications`: a configured destination that cannot be loaded stops the start.

## Non-goals

- A test message to the webhook, or a check of the URL.
- A durable notification queue or a retry.
- Metrics, readiness and alerts. They belong to [issue #156](https://github.com/mikomiel/privilege-broker/issues/156).

## Impact

The notifier, the start of the service, their tests and `docs/configuration.md` change. Routes, stored data and notification content do not. An installation with an unusable file starts today and stops at the upgrade, so the guide and the release notes name the change. To recover, repair the file or remove the setting. A return to the older version needs no change of configuration.

Issue: [#185](https://github.com/mikomiel/privilege-broker/issues/185)
