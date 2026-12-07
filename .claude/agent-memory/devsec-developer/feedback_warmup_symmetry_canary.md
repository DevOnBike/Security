---
name: warmup-symmetry-canary
description: A before/after canary must run the SAME procedure at both ends, warm-up included, or it measures JIT and reports machine drift.
metadata:
  type: feedback
---

A canary timed at the start and the end of a run must use an identical procedure at both ends,
**including warm-up**. A cold median-of-N against a warm median-of-N is not a comparison.

**Why:** measured 2026-08-21 in `Demo/GpuProbe`. My canary took a median of 3 readings with no warm-up
at each end. On a completely idle machine it printed
`CANARY MOVED - SITTING SUSPECT. 94.65 ms at the start, 6.14 ms at the end (-93.5 %)`. The start reading
was JIT plus first-touch of three 1 MiB arrays; the end reading was hot. The guard fired on every run and
said nothing about the machine, which is the same defect as a guard that never fires.

**How to apply:** whenever two numbers will be SUBTRACTED or divided, check they were produced by the
same procedure before you check the numbers. And **read every line of a timed run's output**, not only
the arms you were looking for — this defect was printed in a run I performed and I filtered it out of
my own log. Relates to [[gentle-mutation-reads-as-green]].
