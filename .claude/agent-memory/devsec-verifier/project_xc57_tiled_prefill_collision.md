---
name: xc57-tiled-prefill-collision
description: XC-57 verification 2026-08-21 — the UseTiledPrefillQ4K cross-class collision is real and both directions are SILENT; measured concurrency overlap and the kernel-difference magnitude
metadata:
  type: project
---

Verified 2026-08-21 against `HEAD` (`fad826d`) of `nazgul`, before `xc57-builder`'s fix landed.
Decisive read site, quoted from `git show HEAD:Sources/Main/LanguageModels/Runtime/BatchedQuantProjection.cs`:

```
439: var tiled = (w.IsPrepacked || UseTiledPrefillQ4K) && !DisableRepackedKernelsForParity
```

**Concurrency precondition — EXECUTED, CONFIRMED.** `Tests/xunit.runner.json` sets
`parallelizeTestCollections: true`; neither class carries `[Collection]`, so each is its own
collection. Ran both together with `DEVSEC_RUN_LONG=1`; TRX start/end:
fast test `14:43:50.1240882 → .1757668` (43 ms), model test `14:43:50.1240851 → 14:43:55.6761711`
(5.55 s). Starts **3.1 µs apart**, **overlap 51.7 ms**. The fast test's whole window sits inside
the model test's.

**Direction A (flag forced TRUE under the fast test) — vacuous pass, DERIVED and unobservable.**
The test asserts `weight.IsPrepacked` at `:46`, so `(true || X)` is `true` for both values of the
flag. The kernel selected, the output and the verdict are identical; the "even with the flag off"
property simply goes untested. **No test outcome can distinguish this state**, which is why it
needs a structural fix rather than an assertion.

**Direction B (flag forced FALSE under the model test) — changes VALUES, verdict change NOT
demonstrated.** Two executed measurements, both on `C:\qwen3b\qwen.q4km.gguf` with **no sidecar on
disk** (so `IsPrepacked` was false everywhere and the flag was fully live — instrument checked, not
assumed):

| measurement | result |
|---|---|
| `PerHeadTiledVsWeightStationaryDiagnostics` — same weight, `Dispatch` twice, flag off vs on | max abs diff **1.150e-5**, mean **1.648e-6**, relative **2.255e-6** on values up to 5.1015 |
| `RepackedGemmReproducibilityDiagnostics.DoesTheTiledFlagChangeAnything` — 301-token prompt, 24 greedy tokens, 3 runs per setting | each setting self-consistent, **OFF vs ON 24/24 tokens identical** |

So the two kernels differ at reassociation scale and that did **not** flip a greedy argmax in the
one end-to-end case measurable without editing source. The model test's own arms (~35-token prompt,
16 tokens, arm 1 with a sidecar) were **not** measured — no way to force the flag there read-only.

**The `docs/TASKS.md:269` row overstates one clause.** It says the no-sidecar arm *requires* the
flag true and that only one direction is silent. Measured: the arm requires it true to **exercise
`EnsureRepacked`**, not for the assertion to hold. With the flag false the arm runs
`ProjectBatchedWeightStationary`, never calls `EnsureRepacked`, and the assertion still passes —
**both directions are silent**.

**All three repack levers default OFF** (`Q4KGemvKernel.ResolveFlag`, `:81`, needs `"1"`/`"true"`):
`DEVSEC_REPACK_GEMV`, `DEVSEC_REPACK_ATTN`, `DEVSEC_TILED_PREFILL`. Consequences: in a default
`dotnet test -c Release` the model test is skipped (`ModelFact : LongFact`) so the collision cannot
occur; and the fast test's `= false` is a **no-op against the default**, so its write only matters
when a concurrent writer has set true.

**Five classes write this flag, not two** — the other three are `[ModelFact]` and their windows are
seconds, so model-vs-model collisions are far likelier than the fast-vs-model pair in the row:
`RepackedGemmReproducibilityDiagnostics` (`:125,:132`), `PerHeadTiledVsWeightStationaryDiagnostics`
(`:83,:86,:142`), `TinyBlasTiledPrefillE2EPhase3Tests` (`:170,:176`), plus 8 writes in
`Sources/Benchmark/Q4KPrefillProjectionBenchmark.cs`.

Related: [[verifier-index]], [[xc50-decode-claim-tests]].
