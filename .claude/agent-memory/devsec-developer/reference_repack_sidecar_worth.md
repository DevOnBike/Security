---
name: repack-sidecar-worth
description: The *.gguf.repack sidecar is worth +191% on prefill and NOTHING measurable on decode; it cannot be switched off, and a symlink is not a way round it.
metadata:
  type: reference
---

`GgufLlamaLoader.TryOpenSidecar` (`Sources/Main/LanguageModels/Loading/GgufLlamaLoader.cs:78`) opens
`<model>.repack` **unconditionally** whenever the file exists. There is no environment variable and no
flag. Any measurement of prefill on a machine that has one is a measurement of a different engine from the
one a user without the sidecar runs.

**Measured 2026-08-25 (`XC-76`), interleaved A/B, order alternating, 3 rounds, Qwen2.5-3B Q4_K_M,
9950X3D:**

| phase | with sidecar | without | worth | band |
|---|---|---|---|---|
| pp512, `-t 32` | 316.25 +/- 1.94 t/s | **108.50 +/- 4.33 t/s** | **+191.5% (2.91x)** | +/-4.04% |
| tg128, `-t 24` | 27.92 +/- 0.43 t/s | 27.62 +/- 0.10 t/s | +1.11% | +/-1.60% — **does not separate** |

**So the sidecar is a prefill mechanism only.** Against llama.cpp's 419.70 t/s at `-t 32`, prefill is
**1.33x** behind with the sidecar and **3.87x** behind without it. Decode ratios are unaffected by it.

**Presence is not use, and the A/B is the only proof.** `AttachPrepacked` silently skips a tensor whose
dimensions disagree and `TryOpenSidecar` swallows a corrupt file, so a row saying the file was on disk
proves nothing about whether it did anything.

**Getting a no-sidecar arm: a HARD LINK, never a symlink.** The model is on `C:` and hard links cannot
cross volumes, so the link has to live there too; `mklink /H` needs no administrator rights. **A symlink
does NOT work** — see [[symlink-breaks-mmap-model-load]]. Never delete or move the real sidecar; it is
1327114624 bytes and costs a repack to rebuild.

Related: [[devsec-t-flag-is-two-thread-counts]], [[interleave-or-drift-wears-the-variable]].
