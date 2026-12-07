---
name: project-machine-exclusion-symmetric
description: Plan for making the build/test/benchmark machine-exclusion mutex symmetric and fail-fast; key facts and the central unresolved technical risk
metadata:
  type: project
---

Plan written 2026-08-14: `docs/specs/machine-exclusion-symmetric-complete-plan.md`, STATUS ANALYSIS_READY.
Closes the two gaps `docs/TASKS.md` `PB-7` named and left open on 2026-08-14: (1) mutex name is three
independent string literals with zero references checking agreement, (2) the build only *probes*
(`Mutex.TryOpenExisting`) and never *holds* — so a benchmark/test starting mid-build is not refused, only the
reverse direction is guarded.

**Key facts verified this session, reusable without re-checking:**
- `find_references` on `MeasurementExclusion.MutexName` → exactly 1 use, its own constructor.
- `Main.csproj:45-46` already grants `InternalsVisibleTo` to both `DevOnBike.DevSec.Tests` and `Benchmarks`
  — so the two C#-side mutex-name literals can collapse to one `internal` constant in `Main` with zero new
  references. Directory.Build.targets' XML attribute literal cannot join that (runs before Main compiles) —
  needs a regression test that parses the file as text instead.
- 5 projects build/publish with **zero** exclusion coverage: `Sources/Analyzers`, `Tools/SemanticNavigator`,
  `Templates/`, `Demo/LabWorkload`, `Demo/LabLoadDriver` — none reference `Main`, and the guard is gated on
  `MSBuildProjectName == 'Main'`.
- `ROADMAP.md:517-558` already designs a "three-level machine-exclusion scheme" (Exclusion/Registration/
  Subtraction) — only level 1 (Exclusion) is partially built; Registration (machine-load log) and
  Subtraction (lab-watcher contamination subtraction) do not exist anywhere and are deliberately out of scope
  for this plan (they're for the 24-hour lab measurement, which ROADMAP explicitly keeps off the mutex).

**Central unresolved technical risk, unverifiable on this machine right now (measurement gate held the box):**
`System.Threading.Mutex` is thread-owned, not process-owned (`ReleaseMutex` must run on the acquiring thread).
Whether an MSBuild inline `RoslynCodeTaskFactory` task can acquire in one target and release in a later one
of the same build — the mechanism needed to make "the build holds the lock" symmetric with how the test/
benchmark hosts already do it — is unverified and was flagged as Task 0 (a spike, first in ordering, blocked
until the box is free). A `FileStream(FileShare.None)` alternative (mirroring `Program.cs`'s existing
`fp-run.lock` pattern) avoids thread affinity but has its own open question: does static state in an
inline-task-generated type survive across two target invocations in one build.

**Follow-up requirement folded in mid-task**: every refusal must fail immediately with a named, informative
error (not silent, not a wait) — today the three participants use three different dialects (MSBuild
`error DEVSECMEASURING`, benchmark host's untagged `Console.Error` + exit 2, test host's `Environment.Exit(2)`
swallowed by the VSTest bridge into exit 1 per `XC-17`, compensated only by
`Tests/bin/measurement-refusal.txt`). Left as an open question for the architect (unify on `DEVSECMEASURING`
as a shared printed tag, recommended not decided) rather than resolved unilaterally.
