---
name: project-auto-repack-sidecar
description: 2026-08-25 auto-repack design, re-signed after XC-119 — the sidecar is a MEMORY/start-up feature not a throughput one, the heap route is a measured negative, and writing a sidecar changes generated text
metadata:
  type: project
---

**Plan** `docs/specs/auto-repack-sidecar-plan.md` (STATUS: APPROVED, signed and **re-signed 2026-08-25**,
architecture half only — no analyst round). **ADR** `docs/adr/0002-repack-sidecar-model-identity.md`.

## What the re-sign settled (all numbers from `XC-118`/`XC-119` in `docs/measured-baselines.md`)

**The heap route (`DEVSEC_TILED_PREFILL=1`, no file) is OUT — built, measured, reverted.** Short CLI
invocation, 31-tok prompt / 128 tokens: no-repack **5991.3 ± 17.1 ms** (849-870 MiB) · heap repack
**6558.2 ± 14.7 ms, 9.5% SLOWER** (2045-2058 MiB) · **sidecar 6099.9 ± 75.1 ms (+108.6) at 793-794 MiB —
LESS memory than not repacking at all**, because a mapped view is not private commit. Decode `fixed`
103.8 ± 6.1 / **290.1 ± 21.7** / 141.5 ± 14.2 ms; **`per_token` overlaps within one σ in all three arms**
(39.41 / 39.62 / 40.04) — no decode rate effect anywhere, ~80% of the heap route's +186 ms one-off is
~1.2 GiB of LOH arrays.

**THE SIDECAR IS NOT A THROUGHPUT FEATURE.** The tiled KERNEL carries the warm prefill gain — 98.2% of it
at `pp512`, and at `pp1024` kernel-alone (346.06) BEATS the sidecar (338.90). The sidecar buys **the same
speed at a third of the memory and half the start-up cost**. Any plan or doc selling it on t/s is selling
the wrong thing.

**Writing a sidecar CHANGES GENERATED TEXT.** `IsPrepacked` alone selects the tiled kernel
(`BatchedQuantProjection.cs:502`); measured, 48 greedy tokens from a 31-token prompt DIFFER between kernels.
`BatchedQuantProjection`'s "24 of 24 identical" doc note is from a 301-token prompt and does **not**
generalise. **This is the strongest consent argument and it is independent of disk.**

**Non-AVX2 machines never repack** (two gates: `Q4KGemvKernel.ResolveFlag`,
`BatchedQuantProjection.DispatchQ4K`) — 9.539 vs 9.535 t/s under `DOTNET_EnableAVX2=0`. So auto-generation
must be AVX2-gated or it writes 1.33 GB that can never be read.

**`devsec repack` = 1.01-1.11 s**, byte-identical to the live sidecar (sha256 `32276fcd...`).
**Cold prefill inverts below ~90 prompt tokens** (extrapolated from two lengths, crossover NOT searched);
at 31 tokens the tiled kernel is **1.35× slower cold**. The sidecar's own crossover is unmeasured.

**The 2.91× vs 1.96× disagreement is RESOLVED: COLD vs WARM**, from `GgufBenchDriver.cs:110`'s untimed
warm-up repetition (512 warm 2.87×, 511 cold 2.03×). Prompt length is refuted as the cause.

## Two rulings of my own I had to correct, and they are the lesson

1. I wrote *"there is no value of S1 that rescues A-sync — this is a ruling, not a measurement waiting to
   happen."* **Too strong.** S1 came in at 1.01-1.11 s, +18% on our fixed process cost — a trade a
   reasonable person could take. The conclusion survived on consent and on the build's transient 1.27 GiB,
   but the argument did not. **"No number can rescue this" is the kind of claim that stops people
   measuring.**
2. **My Q1 failed and the defect was SCOPING, not strictness.** *"0 ms added, on a model with no sidecar"* —
   it never bound the sidecar arm at all, so it protected the path the design moves users OFF. Replaced by
   Q1a (no-sidecar path stays at 0) + Q1b (sidecar path gets a **budget**: ≤150 ms whole-process, ≤50 ms
   decode `fixed`, ~1.4× the measured values so it fails on regression, not on noise). **A parameter that
   cannot fail on the change it governs is not a guard.**

## Rulings that held

Off by default / opt-in, `pull` opt-out · **beside the model, never a cache dir** (`ModelCache` is
`internal` in `Cli`; `Main` has no user-profile concept and must not depend on `Cli`) · degrade-to-slow is
right for CONSUMING and wrong for PRODUCING (silence turns a one-off into an invisible rebuild loop) ·
background-during-serving rejected on mechanism.

## Six existing-path defects, none fixed

1. `TryOpenSidecar` misses `UnauthorizedAccessException` (not an `IOException`) → throws out of `Load`.
2. `BuildFromGguf` holds every blob in a `List<Entry>` → peak heap = whole sidecar (~1.27 GiB, LOH).
3. `Write:110` `FileMode.Create` at the destination — no temp+rename (precedent:
   `QLoRAFineTuner.SaveCheckpoint:201-217`).
4. `devsec repack --output <elsewhere>` writes a file **nothing will ever load** (no search path).
5. `devsec doctor` never mentions the sidecar.
6. No identity binding — name + 2 dims + length only. ADR 0002: magic `{2,0}` + file length + index digest
   + ≤1 MB sampled-content digest.

**`XC-117` is a PREREQUISITE, not a caveat.** `RepackedWeightsFile.Open:204` ends in
`new MemoryMappedModelFile(path)`, whose `:39` takes `Length` from `FileInfo` (0 through a Windows
symlink). With the flag reverted the sidecar is the ONLY route to the tiled kernel, so this plan makes a
known unhandled path common.

Links: [[reference-measured-baselines]].
