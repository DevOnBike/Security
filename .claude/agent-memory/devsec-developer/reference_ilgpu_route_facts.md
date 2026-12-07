---
name: ilgpu-route-facts
description: ILGPU 1.5.3 needs only the NVIDIA driver, not the CUDA toolkit; and every ILGPU context registers a CPU device, so a "cuda-only" context still hands you an emulator.
metadata:
  type: reference
---

Measured 2026-08-21 while building `Demo/GpuProbe`.

**Toolkit question, settled by the assembly, not by the package.** `ilgpu/1.5.3` has NO `runtimes/`
folder — five managed DLLs only. Scanning `lib/net7.0/ILGPU.dll` for native library names returns
`nvcuda` and `opencl` and NOTHING else: no `cudart`, no `nvrtc`, no `cublas`. `nvcuda.dll` ships with
the display driver. Every toolkit name (`cublas`, `cufft`, `curand`, `nvjpeg`) is in
`ILGPU.Algorithms.dll` instead, so a cuBLAS arm must be opt-in and must skip on `DllNotFoundException`.
"The package has no native assets" is evidence about packaging; the DllImport scan is evidence about
runtime, and it is the one worth quoting.

**`Context.Create(b => b.Cuda())` does NOT throw on a box with no NVIDIA card.** It returns a context
holding one device whose name is `CPUAccelerator`. So never take `context.Devices[0]` and label the
result GPU — select by `AcceleratorType` and print what you got. See [[gentle-mutation-reads-as-green]]
for the general shape: a fallback that produces plausible numbers is worse than a failure.

**The device timer must end at `accelerator.Synchronize()`, inside the timing helper.** Measured by
deleting that one line: the headline ratio went from 0.13x to 1036.58x on an AMD gfx1036 through the
OpenCL backend. The CPU arm in the same run also slowed 12x, because the unsynchronised device work
kept running underneath it.
