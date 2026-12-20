# Technical design
## Scope and strict policy
Each principal, file and right (read/write) is a binary ACL tuple with version counter. All initial rights are granted. Each authorization artifact is issued only after a current ACL lookup, stores the tuple and cached decision, and represents a descriptor, memory mapping or queued I/O. The strict modeled policy requires the right to be valid when a read, write or completion occurs. This contrasts with real OS interfaces that may deliberately preserve access already granted. No actual host system calls, memory mappings, file writes or device requests occur.

## Strategies
Initial: check ACL on issue only. Continuous: check ACL every use. Periodic: refresh all active artifacts every fixed number of logical events. Global: on policy change mark every active artifact dirty; refresh dirty entries at access. CRAC: mark only active artifacts in the reverse index matching the changed tuple; also compare the stored version to the current tuple epoch at every use and refresh stale entries. A regrant increments the epoch and can restore current access. Closed/cancelled/completed artifacts leave the index. A successful write increments an abstract file mutation counter.

## Experiment
A seeded deterministic generator selects principal, file, right and layer, then changes policy or uses an authorization. Existing request slots complete once, then later queue a new request when permitted; the initial issuance and subsequent queue checks always use current ACL. The same events and issue attempts occur across all five strategies. Each logical event advances first; periodic refresh can occur before that event's policy change. Profiles differ in policy-change probability (stable 4%, mixed 19%, churn 42%, io-heavy 18%; io-heavy preferentially uses one-shot I/O). Seeds 42–51, 150 events, 4 principals, 5 files, period 5. Initial issuance creates 120 artifacts per run (4 × 5 × 2 × 3).

## Metrics
Unsafe allow: operation allowed when current tuple is denied.
Incorrect deny: active artifact denied when current tuple allows.
Full checks: ACL lookups on issue or refresh, including initial setup.
Epoch comparisons: CRAC version checks at each active artifact use.
Inspected: active records visited by invalidation or periodic scan, not full iteration count.
Invalidations: dirty markings on policy changes; repeated markings count.
Unrelated invalidations: global markings outside the actual changed tuple.
Attempts: uses of active artifacts; issue failures and missing artifacts counted separately.
No execution time or physical memory usage is measured. Full ACL checks and version comparisons have different abstract cost and CRAC maintains an index. Do not describe fewer ACL checks as proof of faster runtime.

## Validity
Single-threaded, serialized steps model atomic authorization and commit. No model of parallel races, real kernel locks, page tables, authentication, encryption, hierarchical roles, or actual storage. Epoch/index techniques are established; this is a research comparison of a proposed model. Strict revocation semantics are an assumption, not a claim that conventional OS access is always a vulnerability. No CPU or disk scheduling.

## Interactive workload controller
`js/live.js` provides an independent deterministic event generator that drives the same Shield operations used by the manual modules. The Revocation demo opens with a fixed revoke/access/access/complete/regrant/access sequence on the seeded P1/F1/write artifacts; other profiles use a seeded PRNG with distinct change probabilities and I/O selection. The UI interval advances one event at a time, enforces a user-defined event limit, prevents duplicate timers, pauses when navigating away, and resets all generated state when the run configuration changes. Clock-only stepping is distinct from a workload step. Wall-clock playback speed is a display setting, not a scheduling algorithm or performance metric. The original benchmark generator and the recorded 200 trials are unchanged.
