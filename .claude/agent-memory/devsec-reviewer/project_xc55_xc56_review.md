---
name: xc55-xc56-review
description: XC-55/XC-56 review 2026-08-15 — ThreadStatic parity flag (5 read sites, all pre-fan-out), oracle re-record, and the measured facts that make each verifiable next time.
metadata:
  type: project
---

Reviewed 2026-08-15: `[ThreadStatic]` on `BatchedQuantProjection.DisableRepackedKernelsForParity` (XC-56)
and the re-recorded 2-token Python oracle (XC-55).

**The flag's admissibility argument, re-verifiable in one command.** `find_references` returns **five**
production reads: `BatchedQuantProjection.cs` DispatchQ6K / DispatchQ4K (plain, in the dispatcher) and
DispatchTiledQ4K / DispatchTiledQ6K (`Avx512 = ... && !flag`, evaluated while *constructing* the
`TiledContext` passed to `DevSecParallel.For` by pointer), plus **`CachedMultiHeadAttention.cs:680`**
(`useWholeO`, before its own fan-out). No worker body reads it. The field's doc comment enumerates only
four of the five — the fifth is admissible, but an auditor counting "two + two" will come up short.

**The anti-inert control is empirical, not an argument**: `BatchedPrefillParityTests.
BatchedPrefill_MatchesSingleToken_OnRealQwen` prints `maxAbsLogitDiff=0`. Without the flag in effect on
the driving thread it reads ~0.44. Measured 0 on 2026-08-15, so the scope is live under `[ThreadStatic]`.

**`FinalNorm` and `ApplyFinalNorm` in `CachedGptStack` are two verbatim-duplicate implementations**
(`:255` and `:464`). The batched prefill norms through one, the logit lens through the other, and both
LM-head through the same `ProjectLogitsFrom` — which is *why* `max|logit - lens| == 0` exactly. That
assertion therefore also pins the two copies staying in sync; it is not a tautology.

**A self-consistency check cannot see a wrong row.** `PrefillBatchedQuant:403-405` — one `lastRow` local
feeds both `_lastFinalHidden` and `FinalNorm(...)`, so mutating `rows - 1` → `0` moves subject and oracle
together and the lens test stays green (measured). Only `BatchedPrefill_MatchesSingleToken_OnRealQwen`
catches it (16.31). Do not accept "the lens test pins the row index".

**Measured 2026-08-15, this box, Release:** fast suite 2640 passed / 0 failed / 276 skipped, xunit
duration **22-23 s** over three consecutive runs (wall 24.3-26.2 s) — so a reported "24 s vs ~22 s" is
run-to-run spread, not a regression. LongFact parity trio + `QwenLayer0CompareTests`: 14 passed in 179 s.
Oracle numbers reproduce exactly: cosine 0.99999992, `max|diff| hidden[:4]` 0.00178, logit[198] 11.3741
vs oracle 11.3747, `max|logit - lens|` 0 at both 2 and 26 tokens.

See [[reference-measured-negative-results]] for the perf side of this file's kernels.
