---
name: devsec-t-flag-is-two-thread-counts
description: A thread request resolves to TWO numbers in DevSec — general workers and a separately capped decode-worker count — so "-t 16" is not the same configuration it is in llama.cpp.
metadata:
  type: reference
---

`DEVSEC_PARALLEL_WORKERS=N` sets the general pool. The **decode** dispatch caps itself separately in
`DevSecParallel.ResolveDecodeMaxWorkers` (`Sources/Main/Runtime/DevSecParallel.cs:200`) at
`min(max(1, workers - 1), 10)` unless `DEVSEC_DECODE_WORKERS` overrides it.

Measured 2026-08-25 through `Benchmarks.exe --gguf-bench`, which reports both:

| `-t` | general workers | decode workers |
|---|---|---|
| 4 | 4 | 3 |
| 8 | 8 | 7 |
| 16 | 16 | **10** |
| 32 | 32 | **10** |

**So a comparison run at `-t 16` on both sides is 16 llama.cpp threads against 10 DevSec decode workers.**
`Environment.ProcessorCount` is 32 on this box, so `-t 16` really does lower it — the lever is live, and
the `-t 32 -> 10` row is what proves the cap is separate rather than a rounding of the request.

**Report both numbers or the run states a configuration it did not have.** This is the 2026-08-20 defect
(one thread-pool size reported while two were set, making two six-fold-apart runs look identical) with the
asymmetry built into the engine rather than into the harness. `GgufBenchDriver` prints `n_threads`,
`n_threads_requested` and `n_threads_decode` in every row.

**And llama.cpp does NOT peak at 16 on this box either — it peaks at 12 for decode.** Swept 2026-08-25,
3 rotated repeats, tokens/second:

| `-t` | 8 | 10 | 12 | 16 | 24 | 32 |
|---|---|---|---|---|---|---|
| llama.cpp tg128 | 29.19 | 32.26 | **32.46** | 31.71 | 30.89 | 30.12 |
| DevSec tg128 | 23.48 | 27.17 | 27.83 | 27.89 | **27.91** | 27.80 |
| llama.cpp pp512 | 245.04 | 288.92 | 339.95 | 393.49 | 397.55 | **422.05** |
| DevSec pp512 | 184.02 | 210.85 | 229.04 | 257.05 | 267.33 | **314.59** |

llama.cpp loses **7%** on decode by using all 32 threads, so the 10-worker cap is a property of this box's
memory system rather than an DevSec peculiarity. **A matched `-t 16` comparison measures llama.cpp 2.3%
below its own best and flatters us**: decode is 1.137x matched at 16 and **1.176x** at each engine's own
best. Prefill is 1.318x at each side's best — but read [[repack-sidecar-worth]] before quoting that, it is
3.87x without the sidecar.

Related: [[interleave-or-drift-wears-the-variable]], [[repack-sidecar-worth]].
