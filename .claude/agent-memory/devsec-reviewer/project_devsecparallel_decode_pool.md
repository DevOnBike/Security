---
name: project-devsecparallel-decode-pool
description: DevSecParallel.cs decode spin-pool architecture and 2026-08-14 concurrency fix review — what's verified sound, what's stale, what's untested
metadata:
  type: project
---

`Sources/Main/Runtime/DevSecParallel.cs` has TWO independent worker pools sharing the file:
- **Main pool** (`_gate`, `_startSemaphore`, `_nextChunk` `PaddedCounter`, `WorkerLoop`): claim is gated by
  consuming one `SemaphoreSlim` token 1:1 via a blocking `Wait()`. This makes it **structurally immune** to
  a cross-dispatch straggler race: the moment `Wait()` returns, that worker owes a `_completion.Signal()`,
  so `_completion.Wait()` (and thus the next dispatch) cannot proceed until it does. No generation concept
  needed or present.
- **Decode pool** (`_decodeGate`, `_decodeClaim` `PaddedClaim`, `DecodeWorkerLoop`, spin-then-`Monitor.Wait`):
  workers self-select via polling `_decodeGen`, NOT via a 1:1 token. This has no such early commitment, so
  a descheduled worker's claim could historically race a later dispatch — this was Defect A (2026-08-14,
  CHANGELOG.md ~line 231): generation+index packed into one 64-bit CAS word (`TryClaimDecodeChunk`) fixes it.
  Defect B was a leaked-wake-token park protocol (counted semaphore) → replaced with `Monitor.Wait`/`PulseAll`
  on a plain `object _decodeParkLock` predicate.

**Reviewed 2026-08-14, both fixes verified sound by hand (release/acquire chain traced, no perf-claim-auditor
needed — no new speedup claimed, CHANGELOG explicitly says defect B's benefit is "un-quantified").** Key
invariant that makes the whole thing safe: `_decodeGate` is held for the ENTIRE dispatch including the
`while (Volatile.Read(_decodeRemaining) != 0) spin;` wait, and `_decodeRemaining` is decremented as the LAST
statement in `ExecuteDecodeChunk`'s `finally` (after all reads of `_decodeChunks[index]`) — so remaining==0
provably means no worker is still inside `ExecuteDecodeChunk`, which is what makes overwriting `_decodeChunks[]`
on the next dispatch safe.

**Three real findings, none blocking, all reported:**
1. **No deterministic regression test for Defect A.** The only corroboration is `PrefillCallCountTests`
   (`[LongFact]`, gated on `C:\qwen3b\`) happening to have over-counted calls when the race fired — timing-
   dependent, would likely NOT reliably re-fail if the CAS fix were reverted. `TryClaimDecodeChunk` and its
   backing fields are all `private static`, unreachable even via `InternalsVisibleTo`, so no unit-level seam
   exists to drive it deterministically without reflection (banned) or a testability refactor.
2. **Stale doc references**, both pre-existing text the diff should have touched but didn't:
   `DevSecParallel.cs:333` still says "(see `_decodeParkSemaphore`)" — that field was deleted, replaced by
   `_decodeParkLock`; same comment's "Idle cost is ~0" was literally false pre-fix (measured 14.85 effective
   cores idle burn, `DecodePoolIdleBurnTests`, tracked as `TG-T13` in `docs/TASKS.md`, still OPEN — process-
   wide CPU measurement confounded by 52 tests in one process). `DevSecParallel.cs:577-578` — `ForDecode`'s
   doc says "Same one-claim-per-generation protocol as the main pool"; the main pool has NO generation concept
   and is safe by a structurally different mechanism (see above) — actively misleading now that this diff
   rewrote the very protocol the sentence describes.
3. **"years of continuous decoding" (generation-wraparound safety margin doc) overstates by ~2 orders of
   magnitude** — at this repo's own measured decode rates (14-24 tok/s desktop, ~3.5 tok/s Android per
   [[project_perf_sprint]]/[[project_android_port]] memory) and ~180 dispatches/token, 2^32 dispatches is
   ~days to a few months, not years. Conclusion (astronomically safe) still holds, the word doesn't.

**8 production call sites** confirmed via `find_references` on `ForDecode` — every quantization kernel
(Q4_K/Q6_K/Q8 GEMV and per-head projections) plus both `CachedMultiHeadAttention` decode paths. Confirms
"every decode goes through this" is accurate, not rhetorical.

This bug-fix originated from `devsec-find-bugs-game` (exploratory), so no `docs/specs/*-plan.md` is expected
— consistent with prior CHANGELOG entries dated 2026-08-02 from the same source. Don't flag "missing plan" for
this class of change.
