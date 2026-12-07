---
name: price-duplication-at-one-core
description: To price the extra work a decomposition change adds, force the lever and measure at ONE core — the override still runs items*blocks, so the 1-core arm IS the duplication factor.
metadata:
  type: reference
---

A decomposition change that duplicates work (an extra B pack, an extra im2col gather) is a trade, and
the usual way to size it is a cost model. **Measure it instead: force the lever and run at one core.**

In `Conv2DGemmKernels` the shipping rule never splits when a single worker is present, but
`DEVSEC_CONV_FUSED_M_BLOCKS=n` bypasses the gate, so a 1-core run still executes `nPanels * n` items
and the ratio against `n=1` is the duplication, with no parallelism, no cache contention and no
scheduling in it.

Measured 2026-08-25, VGG-16, 9950X3D: three blocks add **+14.3 / +15.0 / +14.6%** of single-core work on
the 28x28 layers and **+19.5%** on the 14x14 ones, i.e. one extra gather is about **7%** of a panel.
The `m / 145` cost model in `MaxFusedMBlocks` predicts **22%** — three times too expensive.

**And the split still lost at every block count**, so a cheaper-than-modelled duplication is not an
argument for it. Price the duplication and the occupancy separately; do not infer either from the other.

Related: [[core-count-lever-for-conv]], [[harness-carries-own-library-copy]].
