---
name: measurement-scope-is-its-row-title
description: A number's row title IS its scope; restating it wider is a new unmeasured claim. The 0.999x case, and why the 2.98x tiled-prefill flag was STILL reverted.
metadata:
  type: reference
---

**A measured number's scope is its row title in `docs/measured-baselines.md`. A comment that repeats the
number in a wider frame has invented a claim nobody measured, and it will be believed.**

Measured 2026-08-25 (`XC-119`). The row is **"Bias in the Q4_K tiled prefill GEMM"** and it records
**0.999x, an exact tie** for *lifting the `bias.IsEmpty` clause out of the dispatch gate*.
`Q4KGemvKernel.cs` restated it as *"against weight-stationary — which is what this flag actually swaps out
— the measured result is an exact tie"*, and `Runtime/README.md` and `docs/performance-discipline.md`
carried the same widening. **The real ratio for that swap is 2.98x** (325.26 +/- 3.30 against
109.25 +/- 1.68 t/s, `pp512`, `-t 32`, Qwen2.5-3B Q4_K_M, no sidecar). The widened sentence stood for
eighteen days and was the stated reason the flag stayed off.

**Two tells that would have caught it without re-measuring:** the row carried **no conditions** (no model,
no prompt length, no thread count) while every other row in that file does; and its mechanism sentence was
falsifiable by reading twenty lines — `Q4KDotKernel.WeightStationaryChunk` hoists the SCALE decode but
calls `MainDot` against the **packed nibbles once per row**, which is exactly what the tiling amortises.

## The bigger lesson: a 2.98x win on one PHASE is not a win on the PRODUCT

**`DEVSEC_TILED_PREFILL` was flipped to default-on, measured, and REVERTED the same day. It is opt-in.**
Verify before relying on this; it is the shipped state as of 2026-08-25.

- **The prefill win is real**: 2.98x at `pp512`, warm.
- **The default lost anyway.** The in-process repack costs **+1194 MiB** peak private commit and
  **+186 ms once** at the start of decode. A **short CLI invocation** (31-token prompt, 128 tokens) went
  **6558.2 +/- 14.7 against 5991.3 +/- 17.1 ms — 9.5% slower for 2.4x the memory**, and pays it *every*
  invocation. `Sources/Cli` is exactly that case.
- **Cold and warm invert the sign.** `gguf_bench` fires an untimed warm-up rep, so its 2.98x is warm. Cold,
  the crossover is near a **90-token prompt**: 31 tokens is 1.35x SLOWER, 505 tokens is 1.87x faster.

## Measuring decode: three traps, all hit in one task

1. **`gguf_bench --phase tg` CANNOT decode after a real prefill.**
   `Sources/Benchmark/Helpers/GgufThroughputProbe.cs:120-123`'s `ResetForDecode` prefills
   `_decodeSeedToken`, a **single** token, so `-p 512 -n 128` never fires `EnsureRepacked`. Measured
   **180 MiB peak commit in BOTH arms** — identical code, and a null result that means nothing.
   **`Scripts/GenHarness` is the instrument with the right shape** (prefill then decode, one process).
2. **A fixed cost read over a short window looks like a rate loss.** The same +186 ms reads as **1.51x at
   n=8, 1.117x at n=32, 1.039x at n=128**. **Fit `decode_ms = fixed + n * per_token` and report both
   coefficients with bands from PER-ROUND fits.** Here every `per_token` pairing overlapped inside one
   standard deviation (39.41 +/- 0.05, 39.62 +/- 0.83, 40.04 +/- 1.05 ms) while every `fixed` pairing was
   five to nine sd apart.
3. **The sidecar arm is the mechanism discriminator.** mmap'd `.repack` reaches the *same* tiled kernel with
   **zero managed heap**: fixed cost 141.5 +/- 14.2 ms against the heap route's 290.1 +/- 21.7, and
   **793 MiB against 2045** — less than not repacking at all. So ~80% of the one-off is the managed heap,
   not the kernel. **This refutes `XC-118`'s "the sidecar is worth essentially nothing"**, which holds for
   warm prefill throughput and nothing else.

## Other shipped facts from the same task

- **No AVX2 = the flag is inert, not broken.** Under `DOTNET_EnableAVX2=0`: 9.539 t/s unset against 9.535
  on, 292 against 294 MiB. Two independent gates (`Q4KGemvKernel.ResolveFlag` and
  `BatchedQuantProjection.DispatchQ4K`) both require AVX2. **`DOTNET_EnableAVX2=0` is a real arm on this
  box**, not a simulation.
- **Decode's kernel choice never reads the repack.** `CachedFeedForwardBlock.cs:275` gates on
  `Q4KGemvKernel.Enabled`, `CachedMultiHeadAttention.cs:124`/`:180` on `AttnEnabled` — both
  `DEVSEC_REPACK_*`, both opt-in. Nothing per-token reads `IsPrepacked` or `_built`.
- **`Q6_K` prefill already repacks in-process by default** (`UseTiledPrefillQ6K = true`, no env flag, no
  sidecar path), so "this library never spends RAM uninvited" was already untrue.
- **The tiled kernel is not bit-identical.** 31-token prompt, 48 greedy tokens: the two arms produced
  **different text**, both coherent. `BatchedQuantProjection`'s "24 of 24 identical greedy tokens" from a
  301-token prompt does NOT generalise.

See [[interleave-or-drift-wears-the-variable]], [[repack-sidecar-worth]],
[[harness-carries-own-library-copy]], [[warm-vs-cold-prefill-instruments]].
