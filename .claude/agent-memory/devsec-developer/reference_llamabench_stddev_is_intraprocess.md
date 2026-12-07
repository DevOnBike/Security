---
name: llamabench-stddev-is-intraprocess
description: llama-bench's reported stddev_ts is the spread of samples inside ONE warm process and understates its own run-to-run reproducibility by ~50x; cross-session drift on this box is ~2%.
metadata:
  type: reference
---

`llama-bench -o json` reports `avg_ts` and `stddev_ts` over its `-r` repetitions. **That sd is the spread
of consecutive samples inside one warm process. It is NOT the reproducibility of the figure**, and using
it as the pass band for anything is a category error.

Measured 2026-08-25, `XC-76`, `C:\qwen3b\qwen.q4km.gguf`, build `6d5a910` (861), `-t 16`:

| | 11:30 | 13:10 | drift | its own intra-process sd |
|---|---|---|---|---|
| pp512 | 389.37 t/s | 397.61 t/s | **+2.1%** | 5.02 / 5.26 t/s (1.3%) |
| tg128 | 30.97 t/s | 31.57 t/s | **+1.9%** | 0.03 t/s (**0.11%**) |

The tg128 sd understates the cross-session move by **~50x**. Build the band from run-to-run spread of the
reference measured **in the same session**, and print the intra-process figure beside it labelled as
context only.

**Consequence for any DevSec-versus-llama.cpp ratio: the resolving power of a cross-session comparison on
this box is ~2%, not 0.5%.** Within one interleaved session it is much better — the harness's own pp512
run-to-run sd was 0.56%. See [[interleave-or-drift-wears-the-variable]] for why the interleaving is what
buys that.

Harness: `D:\DevSec\Scripts\gguf_bench.py --validate`.
