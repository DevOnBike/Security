---
name: symlink-breaks-mmap-model-load
description: Loading a GGUF through a Windows symlink throws ArgumentOutOfRangeException — FileInfo.Length returns 0 for a reparse point while the map is built to the real file's end.
metadata:
  type: reference
---

**Open, as of 2026-08-25. A product defect I found and did NOT fix**, because it is `Sources/Main` and
needs a plan.

`MemoryMappedModelFile.cs:39` takes its bookkeeping length from one API and builds the map from another:

```csharp
Length = new FileInfo(path).Length;
_mmf = MemoryMappedFile.CreateFromFile(path, FileMode.Open, null, capacity: 0, ...);
```

`capacity: 0` maps to the end of the **real** file. On Windows `FileInfo.Length` for a symbolic link is
the size of the **reparse point**. Measured on one path:

    original  FileInfo.Length   = 2104932768
    symlink   FileInfo.Length   = 0
    symlink   FileStream.Length = 2104932768

So the map is 2.1 GB and `Length` is 0, and every `Slice` fails its own bounds check. The whole load dies
with an **unhandled** `System.ArgumentOutOfRangeException: Slice [261208480, 436238752) exceeds mapped
length 0` out of `GgufLlamaLoader.LoadEmbedding`. **The message names the symptom and never the cause**,
so a user with a symlinked model directory has nothing to go on.

`FileStream.Length`, or the view's own capacity, would be the one-line answer. Linux is unaffected —
`FileInfo.Length` follows symlinks there — so this is Windows-only and CI would never see it.

**Practical consequence for measurement work: use `mklink /H`, not `mklink`.** A hard link is a real
directory entry to the same MFT record and reads the true size; it cannot cross volumes. That is how the
no-sidecar arm in [[repack-sidecar-worth]] was built.
