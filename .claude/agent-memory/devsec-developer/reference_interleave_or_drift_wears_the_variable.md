---
name: interleave-or-drift-wears-the-variable
description: A subprocess slope-fit protocol for tok/s — its conditioning rule, and the 8% monotone campaign drift that made an all-A-then-all-B validity arm produce an arithmetic impossibility.
metadata:
  type: reference
---

`Scripts/gguf_bench.py` measures tokens/second without either engine's internal timer: run the same work
unit at several repetition counts `r`, wall-clock each process from outside, fit `t(r) = fixed + r*work`.
The intercept absorbs process start, model load and warm-up, so none of them has to be modelled.

**Two things decide whether the slope means anything, both measured on 2026-08-25 (`XC-76`).**

1. **Conditioning: the span `(r_max - r_min) * work` must dominate the intercept's wobble.** With
   `r = (2,4,6)`: `tg128` (work 4.03 s, span 16.1 s, intercept ~1.3 s) gave three fits spread **0.4%**;
   `pp512` (work 1.30 s, span 5.2 s, intercept ~2.6 s — twice the work unit) gave **4.4%**, worse than
   llama-bench's own 1.3%. Widening pp to `r = (4,12,20)` took its sd from 17.49 t/s to **2.21 t/s (0.56%)**.

2. **Interleave the two things being compared, alternating order per round.** The first validity arm ran
   the reference once at the start and all harness fits after it. It reported `tg128` **+0.87%** and a
   marginal cost of 4.026 s/rep against the 4.061 s llama-bench claimed to have timed **inside the same
   process** — arithmetically impossible for identical work, therefore drift. The `pp512` arm showed it
   undisguised: three consecutive fits measured the work unit at **1.3706, 1.2767, 1.2609 s — 8% monotone
   over one campaign**. Interleaved, the tg delta fell to +0.51% and both arms passed.

**The "impossible ordering" tell is worth keeping.** A slope that is SMALLER than the engine's own timed
work per repetition cannot be a real difference between the instruments, because a process cannot grow by
less per repetition than the work it timed. `one_fit` now records `slope_over_engine_own` for exactly this.

**The cross-check settled the instrument's own accuracy: `slope / engine's own timer` over 6 llama.cpp
fits was mean 1.0027, sd 0.0115.** The external wall clock and llama-bench's internal timer agree to
0.3%. Over 6 DevSec fits: mean 1.0005, sd **0.0446** — centred correctly, four times noisier, because
DevSec's PREFILL is genuinely variable run to run: its own timer reported 1.7506 to 2.0167 s per pp512
repetition across nine processes (**15%**) against llama.cpp's 1.2739-1.3112 (**3%**). Consequence: the
`tg128` ratio resolved at +/-1.14% and the `pp512` ratio did not (+/-8.80%). That is a fact about the
subject, not about the harness.

**Repeated compiles here ARE byte-deterministic** — two `--no-incremental` rebuilds of `Main.csproj` at
the same commit both gave `b6a146560e3e854e` — so the dll-hash-as-restore-evidence technique is sound.
A hash that changes with a clean `Sources/Main` means **HEAD moved**, not that the build is unstable.

Related: [[llamabench-stddev-is-intraprocess]], [[devsec-t-flag-is-two-thread-counts]].
