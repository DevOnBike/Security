---
name: pipe-deadlock-on-child-output
description: A Popen polled with poll() while stdout=PIPE deadlocks once the child writes past the ~4 KB Windows pipe buffer — GenHarness echoes the whole prompt in its JSON, so any prompt over ~4 KB hangs it AFTER all its work is done.
metadata:
  type: reference
---

**If you poll a child (to sample its memory) instead of calling `communicate()`, its stdout must go to a
FILE, never to a pipe.** A Windows anonymous pipe holds about 4 KB. Once the child fills it, the child
blocks in `WriteFile` and never exits, and the parent loops forever waiting for `poll()`.

**Measured 2026-08-25.** `Scripts/GenHarness` echoes the whole prompt back inside its result JSON
(`Program.cs:123`, `"prompt":`), so a 512-token prompt makes that single line larger than the buffer. The
child sat for six minutes at a **flat 77.3 s of CPU, 3795 MB, 70 threads** — every byte of real work
finished, nothing to show for it. Flat CPU across three samples is the tell that separates *hung* from
*slow*, and it costs one `Get-Process` call.

The shape that works, and it also keeps the memory sampling:

```python
with open(out_path, "wb") as out, open(err_path, "wb") as err:
    proc = subprocess.Popen(command, stdout=out, stderr=err, env=env)
    while proc.poll() is None:
        peak = sample(proc.pid, peak)
        time.sleep(0.05)
```

**Small outputs hide it.** The same polling loop against `Benchmarks.exe --gguf-bench` (~1.5 KB of JSON)
and against `devsec repack` (~400 B) ran fine all day. The bug appears only when the child's output
crosses the buffer, so it will not show up in the probe you write first.

Related: [[reference-measurement-mutex-orphan]], [[reference-benchmark-host-zero-summaries]].
