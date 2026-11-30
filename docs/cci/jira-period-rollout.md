# Jira period capability: rollout gates

`CCI_JIRA_PERIOD_ENABLED` remains false. This draft is not approved for enabling the capability.

When enabled, all Jira tasks using the same connection serialize within the backend process, including normal collections and DirectRun. Different connections remain concurrent. Waiting tasks occupy their pipeline execution slot. The runner logs `Jira connection gate task=<id> wait=<duration>` on acquisition or cancellation; this is lock waiting, not collection duration. Disabling the capability preserves legacy scheduling.

Before enabling:

- Use a single writer process per DevLake database. Do not assume the process-local gate protects another backend or DirectRun process.
- Measure queue, connection-gate wait, and collection durations with the actual shared connection / multi-board workload. Verify the CCI six-hour recovery deadline is not exceeded; do not count the gate log alone as acceptance.
- Accept the normal FULL → period → issue removed from board → normal FULL sequence, including other projects sharing that connection. At present, period-owned raw-data parameters can escape the legacy FULL cleanup predicate. This remains an unresolved rollout blocker; do not enable the capability until ownership/cleanup is corrected and regression-tested.
- Pass PostgreSQL and MySQL migration CI using the registered migration, including with capability disabled.
- Complete CCI request-to-publication/UI integration, audited-version promotion, restart and failure acceptance.

No shared-table cleanup or configuration mutation is part of these operational instructions.
