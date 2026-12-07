---
name: mutate-verdict-false-escaped
description: Scripts/mutate.py verdict() reported ESCAPED for a run whose summary said "Failed: 11" — FIXED 2026-08-25; it now reads both markers and has a third outcome, EXTRACTION FAILED.
metadata:
  type: reference
---

**FIXED 2026-08-25 (`XC-92`). The history is the part worth keeping**, because the same shape will come
back the next time a runner's output format changes.

The defect: `verdict()` found victims with `\.(\w+)(?:\([^)]*\))?\s*\[FAIL\]`. **This runner does not
print `[FAIL]`.** It prints one line per failure:

```
Failed DevOnBike.DevSec.Tests.Core.Kernels.ConvGemmFusedMSplitTests.Forward_MatchesNaiveConvolution(inChannels: 4, outChannels: 36, size: 14, kernelSize: 3, padding: 1) [41 ms]
```

A mutation that reddened **11 tests** was reported as
`*** ESCAPED *** (2795 tests ran and none noticed)`. Every guard above it passed, because the tests
really had run and really had been built. **A false ESCAPED is worse than a crash**: it reads as "the
test is vacuous", and the reader's next action is to weaken a test that was working.

**Now: three outcomes, and the summary's count is the authority.** `victims()` reads both markers;
`verdict()` cross-checks the list against `Failed: N` and returns `EXTRACTION FAILED` when they
disagree in either direction. Reported count, not `len(victims)`, because a `[Theory]`'s cases collapse
to one name.

**Proved on real bytes, three arms — synthetic input is worthless here because a string you write
matches your own regex by construction.** Clean suite: ESCAPED old and new. Real mutation with 2
failures: old ESCAPED, new CAUGHT. Same output with the victim lines stripped: old ESCAPED, new
EXTRACTION FAILED.

**`-v normal` ON THE `dotnet test` COMMAND LINE SUPPRESSES THE SUMMARY LINE, and that turns every arm
into `NO SUMMARY — the host died`. Measured 2026-08-27 (`XC-131`).** Four mutations were run with
`-v normal` so the harness could echo per-test output; the `Passed! - Failed: N, Passed: M` line never
appeared, so `verdict()` correctly refused to guess — while the victim names WERE readable and every
mutation had in fact been caught. **Do not pass `-v normal` to a run whose verdict `mutate.verdict`
will read.** Failure names print at default verbosity anyway; `-v normal` only adds the passing ones.

**A second latent defect in the same file, NOT fixed and still live:** `mutation()` reads with
`io.open(path).read()` (universal newlines) and writes with `newline=""`, so **mutating a CRLF file
rewrites the whole file to LF** for the duration. The restore is `shutil.move` of a `copy2` backup, so
the bytes come back — but a harness killed mid-run leaves the file LF-converted. Conv2DGemmKernels.cs
is LF, so this never bit. The same normalisation is why a `\n` anchor DOES match a CRLF file through
this helper, unlike a binary-mode read in your own script.

Related: [[mutation-theory-test-names]], [[test-output-and-anchors]].
