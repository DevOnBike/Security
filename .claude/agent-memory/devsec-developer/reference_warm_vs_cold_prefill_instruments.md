---
name: warm-vs-cold-prefill-instruments
description: gguf_bench measures a WARM marginal prefill (its driver fires an untimed warm-up rep); GenHarness measures ONE cold Prefill. Same lever, same box, same length — the sidecar reads 2.87x warm and 2.03x cold.
metadata:
  type: reference
---

**Two instruments in this tree measure "prefill" and they measure different quantities. Say which before
quoting any prefill ratio.**

- `Sources/Benchmark/Helpers/GgufBenchDriver.cs:110` runs an **untimed warm-up repetition** before the
  timed ones, and `Scripts/gguf_bench.py` then fits `t(r) = fixed + r*work`, so its figure is the
  **marginal cost of one more warm prefill**. Page faults, JIT warm-up and any one-off lazy work land in
  the intercept and are excluded from the rate.
- `Scripts/GenHarness/Program.cs:91` wall-clocks **one cold `session.Prefill`**, which includes all of that.

**Measured 2026-08-25, one session, one build (`a9b3c5f5e073bc96`), `general_workers 32` on both, model
`C:\qwen3b\qwen.q4km.gguf`.** Sidecar present against a hard link with no sidecar beside it:

| length | instrument | A/B sidecar | A/C kernel only | C/B file only |
|---|---|---:|---:|---:|
| 512 | gguf_bench, warm | **2.87x** | 2.84x | 1.01x |
| 511 | GenHarness, cold | **2.03x** | 1.78x | 1.14x |
| 572 | GenHarness, cold | 2.02x | 1.75x | 1.16x |
| 1024 | gguf_bench, warm | 3.02x | 3.08x | 0.98x |

**That is a 1.41x disagreement at the SAME prompt length with everything else held**, and it is the whole
explanation of `XC-76`'s 2.91x against `XC-105`'s 1.96x. Neither was wrong. Length is not the cause and
goes the wrong way: `XC-105`'s own sweep has the cold ratio *rising* with length.

**Why cold compresses it.** The sidecar arm must fault in an extra 1.33 GB of mapped file on the first
prefill. Cold-minus-warm per arm: sidecar +1.18 s, no-sidecar +1.23 s of a much larger number, tiled
+1.55 s. So the arm with the most to fault in loses the most, and the ratio shrinks.

**Practical rule.** A server doing many prefills gets the warm number. A one-shot CLI run gets the cold
one. Quote the one that matches the user, and never quote either without the word.

Related: [[reference-llamabench-stddev-is-intraprocess]], [[reference-repack-sidecar-worth]],
[[reference-default-valued-mechanism-blind-arm]].
