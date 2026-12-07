---
name: core-count-lever-for-conv
description: For conv scaling arms use PROF_AFFINITY + DOTNET_PROCESSOR_COUNT, never DEVSEC_PARALLEL_WORKERS — the latter shrinks the pool but leaves the work decomposition sized for 32.
metadata:
  type: reference
---

Measured 2026-08-25 on `XC-92`, 9950X3D (16C/32T), VGG-16 via `Scripts/ProfHarness`.

`Conv2DGemmKernels.ResolveMBlocks` (`Sources/Main/Kernels/Conv2DGemmKernels.cs:1590`) reads
`DevSecParallel.MaxDegreeOfParallelism`, which is `Environment.ProcessorCount` — **not** the pool's
`_workerCount`. So `DEVSEC_PARALLEL_WORKERS=N` changes how many threads run and leaves the M-split
decision computed for the whole box, and the N threads roam all 32 logical processors.

Convolution ms at "16 cores": affinity route 17.27 / 17.34 / 17.81; `DEVSEC_PARALLEL_WORKERS=16`
route **18.34 and 21.08** — 15% apart on two consecutive runs. Scaling comes out **5.85x** instead of
**7.02x**, a 17% miss that reads as "the recorded bar does not reproduce".

Route that reproduces: `PROF_AFFINITY=55555555` (even logical ids = one thread per physical core) plus
`DOTNET_PROCESSOR_COUNT=16`. SMT is not a variable here: 32 logical gives 17.19 ms against 17.34 for
16 physical.

Re-runnable harness: `Scripts/xc92_conv_scaling.py` (also `--probes`). Its docstring carries the four
traps with numbers. Two more from the same run:

- `Scripts/ProfHarness/Program.cs:57` calls `double.Parse(String)` with no `IFormatProvider`. Under
  pl-PL `"5.0"` throws `FormatException` and the process dies with exit 3762504530 and no reading;
  `"5"` parses. Pass whole numbers.
- ONNX Runtime's `EnableProfiling` file covers the 40 warm-up runs too. Nth occurrence of a node name
  is the Nth run, so drop the first 40 per node. The profiler costs ORT +5.5% of whole-model wall at
  16 threads against +0.83% at 1, so it DEPRESSES their measured scaling — the gap is a floor.
- `SessionOptions.ProfileOutputPathPrefix` does not take effect; the file lands as
  `onnxruntime_profile__*.json`. Take the name from the harness's stdout, not from a glob.

Related: [[reference-measurement-guard-mechanics]], [[feedback-benchmark-first]].
