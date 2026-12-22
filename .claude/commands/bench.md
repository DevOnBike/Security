---
description: Run a BenchmarkDotNet class from Sources/Benchmark and print its table, with the usual measurement traps checked first
argument-hint: "<filter>  e.g. *XChaCha*, *AesGcm*, *PasswordHasher*, *StreamingAead*"
allowed-tools: Bash(dotnet run:*), Bash(dotnet build:*), Read, Glob
---

Run the benchmarks that match `$ARGUMENTS` (a BenchmarkDotNet `--filter` glob). With no argument, list the
benchmark classes in `Sources/Benchmark` and ask which one to run; do not run everything by default, the
password-hashing benchmarks alone take minutes.

```bash
cd Sources/Benchmark
dotnet run -c Release -f net10.0 -- --filter "$ARGUMENTS"
```

Before you trust a number, check:

- **Release build.** BenchmarkDotNet refuses Debug, but confirm the run says `Release`.
- **Quiet machine.** Note anything else that was running; a build or a test run in parallel invalidates the
  result.
- **Same work on both sides.** When two implementations are compared (pure .NET against Bouncy Castle), read
  the benchmark class: same input size, same key setup inside or outside the measured method on both sides,
  results consumed so the work cannot be optimised away.
- **Setup cost.** Key schedule, object construction and buffer allocation belong in `[GlobalSetup]` unless the
  point is to measure them.
- **Error against difference.** A difference smaller than the reported error or standard deviation is no
  difference.

Report the summary table as printed, the environment line (CPU, runtime, job), and one sentence per
comparison that the numbers support. Do not write a speed claim into `README.md` or a commit message unless
the table in this run supports it; quote the run when you do.

Password hashing is slow on purpose. A faster `Argon2idPasswordHasher` or `Pbkdf2PasswordHasher` result with
the same parameters is suspicious, not good news: check that the parameters did not change.
