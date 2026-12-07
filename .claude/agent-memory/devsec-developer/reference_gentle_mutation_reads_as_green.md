---
name: gentle-mutation-reads-as-green
description: A too-gentle numeric mutation is indistinguishable from a harness that never reached the code; discriminate with a destructive probe and a build-artefact hash.
metadata:
  type: reference
---

A numeric mutation that is too small produces the same report as a mutation that never
reached the running binary: GREEN, with byte-identical output. Do not read either as
"the test is vacuous" until you have discriminated them.

Two cheap discriminators, both used on `XC-99` (2026-08-21):

1. **Destructive probe.** Replace the expression with something that must destroy the
   result (`output[i] = 0f;` in `SingleTokenLayerNormKernel.AddResidual`). RED proves the
   method is on the path and the build took.
2. **Hash the build artefact** across the mutation, e.g.
   `Tests/bin/Release/net10.0/DevOnBike.DevSec.dll`. A changed hash proves the compile
   happened; the same hash after restore proves the restore, better than a source diff.

Measured on the `MiniInstruction` char checkpoint (4 layers, 128 dim, 80 greedy tokens):
scaling every attention/FFN residual update by **0.9 leaves the greedy AND the top-k
sampled text bit-identical**; **0.7 reddens** (`Overfis is a C#.`), 0.5 and 0.2 collapse it.
So an devsec small model has a wide dead band, and a content assertion over its text
cannot detect a small logits change in either decoding mode. Say so rather than claiming
the assertion pins the forward pass.

Related: [[self-consistency-mutation-blind]], [[default-valued-mechanism-blind-arm]].
