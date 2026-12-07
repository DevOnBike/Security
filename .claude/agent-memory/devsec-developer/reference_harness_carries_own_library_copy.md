---
name: harness-carries-own-library-copy
description: Scripts/ProfHarness and friends copy DevOnBike.DevSec.dll into their own bin — building Main or Tests does NOT refresh it, so an env-flag A/B silently runs both arms on the old default.
metadata:
  type: reference
---

Measured 2026-08-25 on `XC-92`. After editing `Sources/Main`, I built `Tests\Tests.csproj` (which builds
Main) and then measured through `Scripts\ProfHarness`. `Scripts/ProfHarness/bin/Release/net10.0/`
held **648ab88645024c58** while `Sources/Main/bin/Release/net10.0/` held **b81dce2eb8d57dcc** — two edits
stale. The A/B toggled a default that only existed in the newer binary, so **both arms ran the old
behaviour** and the run measured nothing.

**The tell was in the numbers, not in any error**: the two arms agreed to three decimals on every layer,
while a control arm that could not have changed moved 1.6%. That is `docs/performance-discipline.md`'s
"the lever is not live", and a flat result is its signature.

**The check that costs nothing**, before any arm runs:

```python
assert sha(r"Sources\Main\bin\Release\net10.0\DevOnBike.DevSec.dll") == \
       sha(r"Scripts\ProfHarness\bin\Release\net10.0\DevOnBike.DevSec.dll")
```

Build the harness's own csproj — `dotnet build Scripts\ProfHarness\ProfHarness.csproj -c Release` —
not just Main or Tests. The same applies to `Scripts/OccupancyHarness`, `Scripts/GenHarness` and
BenchmarkDotNet's generated child project (which copies native assets too, see
[[reference-benchmark-host-zero-summaries]]).

Related: [[reference-core-count-lever-for-conv]], [[feedback-benchmark-first]].

**Confirmed again 2026-08-25 on the auto-repack S2 measurement, with a second-order trap.** `Scripts/GenHarness`
held **7b63e42581b3b7df** (4 days old) while `Benchmarks`, `Cli` and `Main` all held **b6a146560e3e854e**.
Building `GenHarness.csproj` fixed GenHarness — **and rebuilt `Main`, whose dll hash moved to
`a9b3c5f5e073bc96` even though `git diff` shows NO change in `Sources/Main` between the two commits.** That
desynchronised `Benchmarks`, which was about to be the other half of the comparison. So: **after refreshing
one consumer, rebuild EVERY consumer the campaign uses and assert all the hashes are equal**, and do not
treat the dll hash as a stable identity for unchanged source — this build is not byte-reproducible.
