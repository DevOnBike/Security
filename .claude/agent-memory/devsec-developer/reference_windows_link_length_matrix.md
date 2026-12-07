---
name: windows-link-length-matrix
description: Which Windows link kind breaks FileInfo.Length, and why view.Capacity is NOT a legal substitute for a file length (it is page-rounded).
metadata:
  type: reference
---

Measured 2026-08-25/26 on `C:\qwen3b\qwen.q4km.gguf` (2104932768 B) and a synthetic 4097-byte file,
Windows 11, .NET 10, during `XC-117`.

| path shape | `FileInfo.Length` | `FileStream.Length` / `RandomAccess.GetLength` |
|---|---|---|
| plain file | 2104932768 | 2104932768 |
| **file symbolic link** (`mklink`) | **0** | 2104932768 |
| hard link (`mklink /H`) | exact | exact |
| **directory junction** (`mklink /J`) in the path | 2104932768 | 2104932768 |
| **directory symbolic link** (`mklink /D`) in the path | 2104932768 | 2104932768 |

**Only a symbolic link on the FINAL path component breaks it.** `FileInfo.Length` reads the reparse
point's own metadata. A junction or directory symlink is resolved by the path parser before the final
component's metadata is read, so it is invisible to this. A junction is NOT like a file symlink here.

**`view.Capacity` / `SafeMemoryMappedViewHandle.ByteLength` are page-ROUNDED and must never be used as a
file length.** 2104932768 -> **2104934400**; 4097 -> **8192**. Using them for a bounds check hands out
bytes past EOF — a quieter defect than the one it would replace. `MemoryMappedFile.CreateFromFile`
with `capacity: 0` maps the real length correctly through a symlink, because internally it takes
`fileStream.Length`; only the caller's separate `FileInfo` read disagrees.

The fix shape: open the `FileStream` yourself, take `Length` from it, hand that same stream to
`CreateFromFile(stream, null, 0, ..., leaveOpen: true)`, dispose it last. See
`Sources/Main/LanguageModels/Loading/MemoryMappedModelFile.cs`.

Related: [[oswalk-follows-junctions-rmtree-does-not]].
