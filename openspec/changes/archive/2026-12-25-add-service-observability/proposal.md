## Why

A deployer cannot see that the broker stopped working. `/health` always gives the same reply, also when the database is read-only or the certificate key is missing. A failed notification or an approval that nobody used is visible only in the database. PVE requests and audit rows grow without a limit, and there is no supported way to keep a copy of the audit log on another host.

## What Changes

- Add `GET /ready`. It proves a real database commit, free storage and a usable certificate authority key. It issues nothing.
- Add `GET /metrics` in the Prometheus text format: the readiness checks, a durable total for each audit event name, and a counter of HTTP replies.
- Both paths need a bearer token from a file. Without the correct token, the broker replies as for an unknown path.
- Add sample alert rules, each with a short first response.
- Add one maintenance task. It stores the expiry of the requests of both providers and does the retention.
- Give an approval that was not picked up its own audit event.
- Add optional retention for PVE requests and audit rows. Without a setting, the broker deletes none of them.
- Add the host command `privilege-broker-audit` with `export` and `verify`.
- Report an execution with an unknown outcome once, and let an operator mark it as checked.

## Capabilities

### New Capabilities

- `service-monitoring`: readiness, metrics, the access to them, and the sample alerts.
- `audit-log`: stored expiry, retention, export and verification of the audit log, and unknown outcomes.

### Modified Capabilities

None. The decisions, deadlines, wire formats and signatures do not change. Each decision still checks its own deadline. `/health` does not change.

## Impact

The change touches the application factory, the core store and audit modules, both providers, the operator console, package metadata, examples and documentation. It adds schema steps, so a return to an earlier release needs the backup from before the upgrade. It adds no runtime dependency.

Deployers own the monitoring system, the alert delivery, the TLS frontend, the storage for exported files and the schedule of the export.

Not in scope: a hash chain or a signature over the audit log, a push of metrics or logs, tracing, dashboards, an automatic restart, and any deployment. The result report of the PVE worker belongs to [issue #155](https://github.com/mikomiel/privilege-broker/issues/155).

Issue: [#156](https://github.com/mikomiel/privilege-broker/issues/156)
