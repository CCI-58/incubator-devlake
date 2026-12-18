# GitHub recovery request cursor

The bounded recovery collector uses the root request and at most three child
requests, each with 100 HTTP reservations. After the root was exhausted,
`ReserveRecoveryProbe` restarted at ordinal zero on every HTTP call. Encountering
that already-exhausted root cleared the ongoing family's turn again, even when
its previous HTTP call had already used a child request. With another eligible
family in the queue, multi-call verification repeatedly yielded after its first
call and consumed child reservations without completing.

On 2026-12-18, test pipeline5040 reached 18,998 confirmed families and 24 source
unavailable families. The usage then increased from 100 to 250 while those counts
remained unchanged; the pending diagnostics returned to QUEUE_WAIT. The code path
above explains the observed loss of progress after the first request boundary.
This is distinct from intermittent GraphQL response/502 retries during the
initial collection.

A fetch-local `RecoveryProbeCursor` now retains the current ordinal and the
family's started flag between HTTP calls. Only exhausting that current request
clears the turn before moving to the next child. New fetches and process restarts
start with an empty cursor and rejoin the durable queue. Cursor state does not
create quota: each reservation still validates ownership/cancellation and reads
the persisted request usage, shared hourly allowance, and 24-hour deadline.
No database migration or protocol version change is required.

The MySQL regression adds a competing family before the 100th call, verifies
that crossing the boundary yields to that family, then verifies that its second
child-request HTTP call retains the turn. A new fetch must yield again. Existing
400-call, hourly-window, restart, cancellation and expiry tests remain enabled.
CI runs these in the CCI DevLake image workflow; no local test suite substitutes
for that result.

This fixes bounded recovery progress, not the separate metric publication
constraint. The same real workset includes 1,572 unlisted histories; a 400-HTTP
series cannot verify all of them. Unconfirmed dependencies still prevent DORA
publication where independence cannot be proven. History is not deleted or
counted as zero, and collection failure is not rewritten as success.

After merge, use the exact CI-built main commit/image together with CCI's
supported-version pin and the GitOps image pin. Finish or safely terminate the
existing writer before deployment; do not reset its persisted quotas to retry.
