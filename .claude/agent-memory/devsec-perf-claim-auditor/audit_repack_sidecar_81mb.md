---
name: audit-repack-sidecar-81mb
description: 2026-08-21 audit of "the .gguf.repack sidecar saves 81.0 MB managed" on Qwen2.5-3B Q4_K_M — SUPPORTED at 80.9 MiB measured / 81.0000 MiB arithmetic after both arms were re-taken with forced GC
metadata:
  type: project
---

**Claim audited 2026-08-21, HEAD `4155a5a`:** building `C:\qwen3b\qwen.q4km.gguf.repack` removes 81.0 MB of
managed memory, byte-identical output. **Verdict: SUPPORTED for the memory half at 80.9 MiB measured /
81.0000 MiB arithmetic; the "byte-identical output" half is REFUTED and must be reworded.**

**RESOLUTION (same day).** My first pass returned INCONCLUSIVE because the quoted arm 2 (389.6) would not
reproduce. The team lead then re-took BOTH arms on the current binary in one sitting with
`GC.Collect(2, Forced, blocking, compacting)` + `GetTotalMemory(true)`: absent 220.6 / 367.0 / **448.1**,
present 220.7 / 367.1 / **367.2**, delta **80.9 MiB** at "after decode" and −0.1 earlier. **Their forced
arm-2 reading equals my unforced one exactly** (367.1 / 367.2) — two differently-configured instruments
agreeing — and that is also the explanation of the 389.6: it was unforced on an older build and ~22 MB of it
was garbage. **Lesson: a 22 MB non-reproduction of ONE arm did not mean the delta was wrong.** The garbage
sat in both arms and cancelled. Ask "same build for both arms?" before treating a level shift as fatal.

**"Byte-identical output" is refuted by their own follow-up**: identical greedy output at 24 generated tokens,
**DIVERGENT at 64** — the predicted consequence of the arms running different prefill kernels.

**What is exact (EXECUTED, parsed the sidecar index in Python).** The sidecar holds 216 entries. 36 ×
`blk.N.attn_output.weight`, in=2048 out=2048, blob 2,359,296 B each → **84,934,656 B = 81.0000 MiB**.
`(out/8)*(in/256)*1152` reproduces all 216 blob lengths exactly. `GenHarness.Mark` divides by 1024², so its
"MB" is MiB. Full sidecar: ffn_gate 36, ffn_up 36, ffn_down 18, attn_q 36, attn_output 36, attn_k 36,
attn_v 18 = 1265.6 MiB. **Every repackable Q4_K tensor is covered**, so with the sidecar present no env flag
can force a runtime repack — there is no positive control available on that arm.

**Why exactly attn_output and nothing else.** With no env flags: `Q4KGemvKernel.Enabled` /`AttnEnabled`
/`TiledPrefillEnabled` are all opt-in and off, so FFN gate/up decode takes `gateUpKind == 1` (no repack) and
`DispatchQ4K` computes `tiled = (w.IsPrepacked || UseTiledPrefillQ4K) && ...` = false in the no-sidecar arm
(`Sources/Main/LanguageModels/Runtime/BatchedQuantProjection.cs:502`). The only surviving `EnsureRepacked` is
`CachedMultiHeadAttention.TryDecodeWholeOutput` (`CachedMultiHeadAttention.cs:592`), which is default-on and
runs 36 times. `Q4KWeight._built` is a rooted field, so those 36 arrays are live for the process lifetime and
cannot be garbage.

**The arms are NOT one lever.** `IsPrepacked` alone turns the tiled prefill GEMM on, bypassing the env flag —
so arm 1 and arm 2 run **different prefill kernels**, not merely different allocations. `docs/measured-baselines.md:3193`
records the same short-circuit from the other direction.

**The instrument's numbers, re-taken on HEAD `4155a5a`, sidecar present (arm 2 only):**
managed after LoadGguf 220.7 / after CreateSession 367.1 / after decode **367.2 MB**, three consecutive runs,
spread 0.0 MB, and identical under workstation/server/non-concurrent GC. The quoted arm 2 was 389.6 MB —
**22.4 MB higher**. `HEAD~3..HEAD` (all 2026-08-21) touched exactly the two governing files;
`GgufLlamaLoader.cs` now skips renting the 16 MiB `oFull` F32 scratch when every layer takes whole-O. So the
quoted pair was taken on a build that no longer exists.

**Live-vs-garbage, without editing GenHarness (which reports `GC.GetTotalMemory(false)`).** Squeeze from
outside: `DOTNET_GCHeapHardLimit=1A000000` (436.2 MB) + `DOTNET_GCConserveMemory=9` → still 367.1/367.2, and
`19000000` (419.4 MB) → `Out of memory.` **The reading is live; it cannot be squeezed.** This technique is
reusable on any harness here that reports an unforced heap figure.

**Other measured facts worth keeping.** CreateSession→after-decode grows the managed heap by **0.1 MB**
(prefill + 24 tokens) with the sidecar — decode really is zero-alloc. CreateSession(2048) costs 146.4 MB,
matching a 144.0 MiB f32 KV cache (36×2×128×2048×4×2). GenHarness has **no `Mark` between prefill and decode**,
so no reading from it can attribute an allocation to one rather than the other.

**The sidecar's CONTENT is verified, and nothing in the product verifies it.** `Q4KWeight.SetPrepacked`
(`Q4KWeight.cs:147`) checks the blob **length only**, never the bytes — a sidecar built from a different gguf
or an older repack attaches silently. I transcribed `Q4KRepack.MakeBlockQ4Kx8` into Python, parsed the gguf
header for tensor offsets, and compared **48 `block_q4_Kx8` blocks byte-for-byte** across
`blk.0/35.attn_output`, `blk.17.ffn_gate`, `blk.3.attn_k` (both 2048² and 2048×11008): **0 mismatches**.
Reusable: the script shape is gguf-header parse → sidecar index parse → recompute → compare.
**My own false alarm, worth remembering:** a first pass compared `scales[96]` by byte MULTISET and reported a
mismatch. That field is **re-encoded, not permuted** (`Q4KRepack.cs:135-186`), so the multiset test is
meaningless on it. `d[8]`, `dmin[8]` and `qs[1024]` ARE permutations and multiset-compare correctly.

**Sibling claims settled the same day, so do not re-audit them.** TTFT **SUPPORTED**: prompt-length sweep,
7 lengths x 3 rounds, order shuffled, leading arm alternated, canary `load_ms` 276-309 ms across all 42 runs —
overlap below ~78 prompt tokens (read no direction there), then 1.06x / **1.50x** / 1.65x / **1.96x** at
78 / 156 / 286 / 572. The CLI's "~1.6x" is fair mid-length and understates long prompts. The suspected
short-prompt inversion is **REFUTED** — it was one arm's 296 ms range against the other's 81 ms, i.e. the box
moving, not the arms differing. Decode "7.7% faster with sidecar" stays **INCONCLUSIVE**: opposite sign at
8 tokens, 7.7% against a 3-4% cross-process floor, no canary, thin mechanism.

**Verdict-process lesson, now in my seven-ways list.** When ONE arm of a two-arm claim fails to reproduce,
ask whether both arms shared a build and a sitting **before** reaching a verdict. A level shift with a
cancelling common term is not a cross-build subtraction, and treating them alike cost this claim one
wrong INCONCLUSIVE.

See [[traps-this-box]], [[benchmark-class-map]].
