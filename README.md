# Agent Governor NG

## Current operator candidate

The prepared combined candidate targets Ubuntu 22.04 amd64. Use its source-free
[operator guide](https://github.com/unpingable/unpingable-site/blob/dev/operator-beta/constellation/combined-candidate/README.md) for download verification, exact package installation,
separate enrollment, Workbench, currentness and day-two recovery. It is a neutral
owner-review candidate; BC1 is not tagged or published. Component source alone
does not install the composed product or grant authority.

The component-specific development and historical records below retain their
own narrower scope; they are not installation instructions for this candidate.

New here? Read the [component guide](docs/public-guide.md) for the supported
entry points, deployment trust boundary, formal-claim scope, and recovery model.

## Historical implementation status (2026-08-10)

AG-ng is the canonical durable governor of exact-work occurrences. The
production-reachable path is `ag-loopctl` -> `CampaignEngineV1` ->
`GovernedLoopKernelV1` -> `CampaignStoreV1`: AG records the exact proposal,
resolves fresh observation and current standing, decides admissibility,
durably spends one AG authorization, issues one exact record to Docket, and
consumes Docket settlement into observation-required or reconciliation state.
Docket owns execution custody and attempt identity; executors own mechanics;
the generic dispatch/outcome/reconcile transport law is Docket-owned as
`docket.governed-executor-transport/v1`, and `ag-effectd` implements it
independently while retaining its sealed plans, journal, and mechanics receipts;
NQ owns diagnostic evaluation; Nightshift owns recurrence. This implementation
was qualification-ready development code at that historical date. The current candidate lead and exact scoped release records supersede that earlier qualification status. Older vertical documents remain valid only for the narrower
surfaces they explicitly name.

Agent Governor NG is a Rust hard successor to the classic Python Agent
Governor. Its authority boundary is deliberately narrow:

> Workers propose. AG governs one exact occurrence. Docket custodies one
> attempt. An authority-neutral executor performs only the exact mechanics.

External harness authors can start with the
[`AG-ng + Docket adoption quickstart`](docs/ag-ng-docket-adoption.md). It builds the exact
qualified Docket revision and runs a deterministic non-Git managed-file example through
authorization, custody, duplicate handling, acknowledgement-loss uncertainty, restart, and
reconciliation without an LLM subscription.

The workspace is organized around non-convertible judgment-family types, an
unprivileged governor daemon, a credential-isolated provider daemon, and a
minimal privileged effect broker. The initial production target is a
single-host Linux service for contained batch work, Git managed-ref promotion,
managed files, and systemd units.

The pure kernel is crosswalked against the public Governed Admissibility
Calculus v14 through an explicit, non-authorizing adapter. The adapter binds
native Rust decisions to a reviewed specification revision and operational
context; it cannot deserialize or convert them into runtime authority. See
`docs/formal-calculus-crosswalk.md` for correspondence and non-correspondence
claims.

AG-ng also retains the historical standalone producer and conformance fixtures
for authenticated authorization issuances to an external governed-work runtime.
That non-canonical example surface uses a caller-owned in-memory decision ledger;
see [`docs/docket-issuance.md`](docs/docket-issuance.md). The durable production
issuance path is the C1 `CampaignStoreV1` path described below. In both paths an
issuance record is not authority, does not prove execution, and does not make a
downstream claim admissible.

The `ag-campaign` crate now contains the pure generic occurrence/FSM law; the
transactional program counter and spend/attempt/settlement journals live in
`ag-store`, and `ag-app` composes the live observation, standing, Docket, and
human-authority boundaries. Residual preservation, bounded probe/retry/
escalation facts, reconciliation, and authority-safe halt/resume are part of
that path. The former fixed-stage campaign office is retired; its disposition
record is retained only as history in
[`docs/campaign-orchestration-office.md`](docs/campaign-orchestration-office.md).
The single current ownership, crash, retry, deployment-root, and qualification
law is [`docs/governed-loop-c1.md`](docs/governed-loop-c1.md).
Its minimal one-shot-process provisioning, restart matrix, custody assumptions,
structured inspection surface, and honest physical-environment limits are in
[`docs/governed-loop-deployment-qualification.md`](docs/governed-loop-deployment-qualification.md).

For Monitor's enrolled systemd Start profile, `ag-loopctl
inspect-indeterminate --database DB --executor-plan PLAN --docket DOCKET
--docket-state DIR` checks replay and the genesis-pinned Docket record using
the same signed issuance, custody, plan and executor binding checks as
execution. AG and Docket must agree on the first indeterminate record,
including its evidence digest and reconciliation reference. Docket may
retain a transport failure even after the executor recovers a reservation
and records a different terminal unknown. Both qualify together only for
the same attempt and marker, with no Docket settlement and a verified
indeterminate executor receipt. Missing receipts, open reservations and
known outcomes block archival. Inspection alone provides no lasting fence.

Root operators use `constellation-remediation-consumer --archive-indeterminate`
as described in Monitor's `packaging/remediation/README.md`. The consumer
holds its pass lock and invokes `ag-loopctl archive-indeterminate` with the
same four paths and a JSON `--request` naming the campaign, occurrence,
issuance, attempt, work, reason and observed unit state. Running the AG
subcommand alone leaves the consumer episode open.

AG reserves the campaign directory exclusively. Ordinary engines take a
shared lock for their entire lifetime, including time spent waiting for
Docket during recovery. AG also reserves the SQLite writer slot on Docket's
local `state.sqlite` before inspection and holds the systemd executor's
path and store locks through retirement. After Docket's inspector returns
and again immediately before the first rename, AG refuses if either executor
pathname no longer names the locked inode. This blocks a concurrent
settlement commit and new mechanics. The terminal receipt is immutable, so delayed
ordinary reconciliation cannot produce a known outcome. AG rolls
back the empty Docket transaction. Use the matching local AG and Docket
versions and retain the genesis-pinned programs and key material.

The live directory contains other files and earlier archives. AG checkpoints
the campaign and intervention ledger, writes private `ag-disposition.json`
under `archive/<campaign>/` with the SHA-256 of each file under `files`, and
syncs that file and its directory. Only then does it retire the main database
by atomic rename.
It moves only inventoried sidecars and syncs both directories before reporting
success. A retry checks the original request, replay, Docket and executor
evidence, and every file digest across both locations. A conflicting or
unaccounted move stops the operation. The archived campaign still requires
reconciliation. The disposition is separate from the governed transition log.

Both AG and Monitor dispositions retain the operator testimony and the
same inspection. Under `inspection`, the original Docket record lives at
`current.state.reconciliation_required.indeterminate`, including `evidence`
and `reconciliation`. The full canonical receipt is in `executor_receipt`
and its SHA-256 digest is in `executor.receipt`. Neither record replaces
the other or establishes whether Start ran.

The loopback-only read interface is presented as **Phosphor-ng**, with the
qualified Rust package/binary name `ag-operator-ui`. Its campaign/occurrence
contract is in [`docs/operator-ui.md`](docs/operator-ui.md); it is a
canonical-fact projection with no runtime mutation surface. Maude/Phosphor-ng
roles, vocabulary, semantic deep links, and legacy Phosphor disposition are in
[`docs/operator-surface-convergence.md`](docs/operator-surface-convergence.md).
Authenticated operator intent is represented by several exact, narrow request
classes—never a generic retry—and is specified in
[`docs/governed-intervention-contract.md`](docs/governed-intervention-contract.md).
Those records select only existing authority-safe laws and do not themselves
mint standing or authorization. No browser write surface exists.
The production loading dock for those records is the authenticated one-shot
ingress in
[`docs/governed-intervention-ingress.md`](docs/governed-intervention-ingress.md).
It preserves exact inspected bytes, binds the configured submitting service
and target runtime, and returns immutable custody/evaluation receipts.
Submission is delivery of intent, not authorization.
For newly authenticated Maude handoffs it also displays Nightshift's separate
session-issuer/producer custody projection; that ingress fact is explicitly
not standing or authorization.

This repository does not preserve the classic command, API, database, or
authority-token surfaces. The Rust-only frozen archive verifier treats classic
files as bounded opaque evidence and never imports them as runtime authority.

The current tree also contains one deliberately bounded live-worker slice. In
the `development` security profile, `agd` can launch an offline worker selected
from a root-reviewed fixed executable/argv catalog inside a private Bubblewrap
proposal workspace. The worker receives a non-transferable session identity
and may return only authenticated candidate material; `agd` reconstructs the
reviewed mapping and `ag-effectd` still owns compilation and persistence of the
canonical proposal. Session authority is durably bound and tombstoned rather
than recreated after exit or restart. This slice admits exactly one live worker
at a time; while it is live, `agd` refuses other blocking proposal/launch work
so deadline supervision cannot be starved.

That development path can now carry one strict, self-contained Git bundle into
an independently ratified managed-pointer proposal. `ag-effectd` alone derives
the exact base/post trees and target bindings, durably arms a one-shot commit,
and compare-and-swaps one configured, existing loose ref that is not checked
out under the target owner. Success requires independent ref/tree readback;
ambiguity requires reconciliation. This is a managed-ref lifecycle only: it
does not synchronize or write a live checkout, and a packed-ref-only target
refuses.

This is not a production containment claim. `production` and
`high_assurance` configurations reject the development launcher, and the
packaged `agd.service` namespace restrictions are not a host for it. The
managed-pointer broker now has code-level live activation gating and a
complete inspectable activation receipt, but its host/Git/filesystem,
power-loss, and package matrices remain unqualified. Provider adapters, typed
systemd effects, admitted check launch, and production worker qualification
remain pending.

See `docs/architecture.md` and `docs/source-baseline.md` for the implementation
contract and source custody. Operational reviewers should also read
`docs/deployment.md`, `docs/managed-pointer-activation-readiness.md`,
`docs/clean-host-activation-qualification.md`, `docs/backup-restore.md`,
`docs/release-checklist.md`, `docs/worker-qualification.md`, and
`docs/migration-m8.md`; the current tree is explicitly not production
deployable until that checklist closes.

The live worker ingress substrate has its own qualified gate,
`scripts/run-worker-qualification.sh`, described in
`docs/worker-qualification.md`. It exercises the ingress path end to end against
a feature-gated fixture worker under real bubblewrap confinement, and it is
separate from the packaged test step because it needs host prerequisites a
package builder cannot guarantee. It qualifies the **ingress substrate**, not a
production worker; production worker qualification remains pending as stated
above.

## Operational ECAD composition

Phosphor-ng is the read-only browser and terminal renderer for retained
investigations. It renders posture, evidence, boundaries, and custody without
granting authority or replacing owner interpretation. See the local
the historical Operational ECAD journey (private retained qualification record).

## Beta work planning

See the [current beta work plan](docs/BETA-WORK.md) for owned requirements, exclusions, dependencies and GitHub issues. Plan publication does not start implementation or transfer qualification.
