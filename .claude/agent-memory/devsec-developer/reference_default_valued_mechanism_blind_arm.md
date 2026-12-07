---
name: default-valued-mechanism-blind-arm
description: A test cannot tell a correct default from a broken one when both equal default(T) — the discriminating arm must push the default AWAY from default(T); measured on XC-57's DEVSEC_TILED_PREFILL.
metadata:
  type: reference
---

When a fix's whole point is "the default survives", **no in-process observation discriminates while the
default happens to equal `default(T)`.** Run the arm that moves it.

Measured 2026-08-21 on `XC-57`. `BatchedQuantProjection.UseTiledPrefillQ4K` defaults to
`Q4KGemvKernel.TiledPrefillEnabled` (a `static readonly` = `DEVSEC_TILED_PREFILL` AND AVX2). The rejected
fix — `[ThreadStatic]` on a field WITH an initialiser — leaves every non-first thread reading `false`.
Mutation M2 installed exactly that shape:

| arm | result |
|---|---|
| `DEVSEC_TILED_PREFILL` unset (default `false`) | **GREEN — survived**, correct and broken are both `false` |
| `DEVSEC_TILED_PREFILL=1` (default `true`) | RED, `Flag_DefaultsToTheEnvironmentValue_OnEveryThread` |

The env-var arm is also the capability probe: its RED proves the box resolved the default to `true`
(i.e. AVX2 present), so a GREEN there would have been ambiguous rather than a pass.

**The complementary trap in the same run:** mutation M3 (getter ignores the per-thread override) is red only
with the env var UNSET — with it set, returning the default still returns `true` and the tiled path runs. So
neither arm alone covers the mechanism; **run both, and say which mutation each one catches.**

The fix shape itself, for the next flag with an initialiser: `[ThreadStatic] private static bool? _override;`
plus `get => _override ?? <process-wide default>;`. A nullable thread-static needs no initialiser — `null`
on every thread — which is precisely what removes the trap. See [[reference-mutating-an-armed-analyzer]] for
the other case where the mutation cannot reach the oracle.
