# NexusShield
## Cross-Layer Permission Revocation Research Laboratory

An offline browser-based operating-system security simulator exploring consistency of previously issued authorization artifacts when a policy changes. No CPU or disk scheduling is implemented.

Open `index.html` in a normal browser with the `css` and `js` folders beside it. No installation, server or runtime dependencies are required.

The interface groups modules across a left-hand navigation sidebar: **Workspace**, **Policy analysis**, and **Research evidence**. The header displays the current simulation policy and logical event counter.

## Live simulation
Open **Overview**. Select a policy, refresh interval, workload, seed, event count and playback speed. **Run** executes a sequence of modeled operations, updates the counters, charts and audit entries, and stops at the event limit. **Pause** stops automatic playback; **Step +1** executes exactly one workload operation. **Clock +1** advances time without executing a workload action (periodic refresh may still occur). **Reset / Apply settings** starts with a new seeded state; Run again replays a completed workload. Editing policy, seed, workload or event limit resets the simulation when launching or stepping. Leaving Overview pauses playback so other views can be explored without concurrent state changes.

For a clear demonstration, select **Initial** and **Revocation demo**, a six-event limit and seed 42. Run to observe three stale approvals after revocation. Then select **CRAC**, reset and run the same workload; those three operations are denied instead. The opening sequence is deterministic on a fresh workspace. Manual changes to the workspace can change the outcome. The live generator is separate from the recorded paired benchmark, and exported audit evidence includes manual operations as well as generated events.

## Functional views
1. Overview — automatic seeded workload with Run, Pause, Step, Clock, Reset, live progress, security counts and event history.
2. Process identities — principal and resource ownership.
3. Permission matrix — direct read/write authorization and per-tuple version counters.
4. File descriptors — issue, access and close modeled descriptors.
5. Memory protection — issue and access modeled read/write mappings.
6. Pending I/O — queue, cancel and complete one-shot requests manually.
7. System call monitor — modeled access decisions and violations.
8. Revocation scenarios — compare descriptor, mapping, in-flight I/O and regrant sequences.
9. CRAC controller — exact dependency-key invalidation and version revalidation.
10. Dependency graph — inspect active authorization dependencies by tuple.
11. Experiment laboratory — paired seeded trials, metric comparison, CSV/JSON exports.
12. Audit trail — chronological security evidence and JSON export.
13. Methodology — definitions, policies and limitations.

## Research proposition
Cross-Layer Revocable Access Controller (CRAC) tracks a reverse index from (principal, file, right) to active authorization artifacts. On change, invalidate matching entries. At use, compare versions and revalidate stale entries. Compare this design with initial-only, continuous, periodic and global-invalidation policies. It is a proposed model and evaluation, not a new kernel or proven novel research.

## Reproduce benchmark
Experiment Lab: seed 42, events 150, principals 4, files 5, refresh period 5, repetitions 10. Run mixed, stable, churn and io-heavy profiles separately. All 200 recorded policy trials are available in docs/benchmark.csv and docs/benchmark.json. The experimental engine performs no real I/O.

## Tests
With Node.js installed:
```sh
node tests/engine.test.js
node tests/ui.test.js
node tests/live.test.js
```
The second test uses a mocked DOM and verifies rendering and handlers, not a real browser. Test the application on the submission computer.

See docs/TECHNICAL.md, docs/BENCHMARK.md, docs/DEMO.md and docs/CONTRIBUTIONS.md for research details.
