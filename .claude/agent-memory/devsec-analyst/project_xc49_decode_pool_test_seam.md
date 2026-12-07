---
name: project-xc49-decode-pool-test-seam
description: XC-49 plan (decode-pool claim-protocol regression test) — the live-background-thread hazard found while designing the test seam, and the recommended seam shape
metadata:
  type: project
---

Plan: `docs/specs/xc-49-decode-pool-claim-race-test-plan.md`, STATUS: ANALYSIS_READY (awaiting architect
sign-off on the seam option).

**The reusable finding, not specific to this task**: `DevSecParallel`'s decode spin-pool background threads
(`DevSecDecode-*`) are spawned in the static constructor and live for the WHOLE TEST PROCESS by default on
every non-Android platform (`_decodePool` defaults true; dev box + Linux CI both qualify). They continuously
poll `_decodeGen`. **Any test that writes `_decodeGen` directly (bypassing the `_decodeGate`-locked
`ForDecode` path) wakes them, and they will call `_decodeChunks[index].Body(...)` through an unmanaged
function pointer that the test likely never populated safely — a process-crash hazard (undefined behaviour,
not a catchable exception), not merely a flaky test.** This applies to ANY future seam work on
`DevSecParallel`'s decode pool, not just XC-49. The safe pattern: manipulate `_decodeClaim`/
`_decodeChunkCount` directly (fine — background workers only call `TryClaimDecodeChunk` in response to a
`_decodeGen` change, so a test that never touches `_decodeGen` cannot be raced by them), never touch
`_decodeGen` outside the real dispatch path.

**Seam recommended (option D of 4 compared): thin `internal static ...ForTest` accessor methods**, not
widening the private fields/`private static` methods to `internal` directly. Widening the raw `_decodeClaim`
field to `internal` hits `CS0052` (inconsistent accessibility) because its type `PaddedClaim` is a `private`
nested struct and would ALSO need widening — a real, concrete compile-time cost the "just widen visibility"
framing misses. Precedent for the `...ForTest` pattern already in this codebase:
`Sources/Main/LanguageModels/Runtime/StackWeights.cs:88-89` (`internal static StackWeights ForTest(...)`,
`#pragma warning disable DEVSEC001 // test-support factory (InternalsVisibleTo), never on a runtime path`).

**Also recommended against**: a real-threaded stress harness (the client/reviewer's first-instinct proposal).
The defect is a pure function of static state + a `generation` argument — fully reproducible single-threaded
by seeding `_decodeClaim` to belong to generation `G+1` and calling `TryClaimDecodeChunk` with stale `G`.
Timing-dependent alternatives risk joining `TG-T12`/`TG-T13` (this repo's existing load-sensitive-test class).
