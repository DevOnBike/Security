---
name: oswalk-follows-junctions-rmtree-does-not
description: Python os.walk DESCENDS into a Windows directory junction while shutil.rmtree does not — a scratch-cleanup near-miss over the irreplaceable C:\qwen3b fixtures.
metadata:
  type: reference
---

**Never create a directory junction inside a scratch directory you intend to delete recursively, unless
you delete the junction first.** Measured 2026-08-26 during `XC-117`.

A junction at `Tests\bin\xc117\links\junc` -> `C:\qwen3b` was created to answer whether a junction
shows the reparse-point length defect. On cleanup:

- **`os.walk` DESCENDED into it** and listed all 14 real fixture files under `C:\qwen3b`, including
  `qwen.bin` (13.6 GB) and `qwen.q4km.gguf`, as if they were inside the scratch tree.
- **`shutil.rmtree` did NOT follow it** — it unlinked the junction itself, and every fixture survived
  byte-identical (size + first-1-MiB sha256 re-checked after).
- A **directory symlink** (`mklink /D`) in the same directory was skipped by BOTH.

So the outcome was safe, but the *listing* was indistinguishable from a listing of files about to be
deleted. Two rules: **delete a junction explicitly (`os.rmdir` on the junction) before any recursive
delete**, and **re-verify the fixture sizes and hashes AFTER the cleanup, not only before it** — the
pre-cleanup check that was already run would not have caught this.

`C:\qwen3b\qwen.q4km.gguf` carries a hard-link count of 2 that predates this work; do not read that as
litter left by a link experiment.

Related: [[windows-link-length-matrix]].
