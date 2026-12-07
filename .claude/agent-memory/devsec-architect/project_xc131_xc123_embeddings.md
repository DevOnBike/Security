---
name: xc131-xc123-embeddings
description: 2026-08-27 XC-131/XC-123 SIGNED — Embed pooled the PRE-final-norm state; the fix is free; the shipped test was green throughout; /v1/embeddings is NOT affected.
metadata:
  type: project
---

**Plan:** `docs/specs/xc-131-xc-123-embedding-postnorm-and-qwen3-embedding-plan.md` (STATUS: SIGNED).
ADRs **0003** (persisted vector store carries an `EmbeddingSpaceId`, `FileVersion` 1→2) and **0004** (new
public GGUF decoder-LM embedder in `Sources/Main/LanguageModels/Embeddings/`).

**Why:** `CachedLlamaSession.cs:1041` read `_stack.LastFinalHidden` (PRE-final-norm) for every embedding
vector ever returned. HF `last_hidden_state` and llama.cpp use POST-norm. Mean pooling measured
0.83-0.89 cosine against `llama-embedding`; post-norm reaches 0.9994+.

**How to apply — five facts that cost real work to establish and will not be obvious next time:**

1. **The fix is FREE.** `DecodeWithoutLogits` writes BOTH states three lines apart —
   `CachedGptStack.cs:334` (`_lastFinalHidden`, pre) and `:336` (`ApplyFinalNorm(... _finalHidden)`, post).
   No extra arithmetic, no allocation. Do not let anyone frame this as a perf trade.
   But `_finalHidden` is reachable only via `public void GetLastFinalHidden(Span<float>)` at `:811`, which
   **copies** — on a per-token loop that needs an `internal` span accessor instead.
2. **The shipped test was green through the whole defect and would stay green after the fix.**
   `Tests/LanguageModels/Runtime/EmbeddingsTests.cs` asserts only unit-norm, determinism and
   `related > unrelated`. All three hold for the WRONG vector. **The oracle was relative; the defect was
   absolute direction.** This is the generalisable lesson, not an embeddings fact.
3. **Per-vector parity is NOT a predicate over similarities.** Re-quantising an already-Q8_0 file moved
   per-vector cosine by 1.4e-4 and the PAIRWISE `cos(text0,text2)` by 8.5e-3 — 60x. Similarity is what
   callers consume. Same shape as [[xc65-culture-analyzer]]: a predicate signed over the wrong member set.
4. **`POST /v1/embeddings` is NOT affected.** `Sources/Server/OpenAi/EmbeddingsExchange.cs:20` is typed
   `SentenceEmbedder` (BERT/WordPiece). Verified by reading the signature. The brief's blast radius of 6
   `DevSecClient.Embed` sites was complete.
5. **`SentenceEmbedder` is `ForBgeEnV15` / `ForE5`, NOT `FromBge`/`FromE5`, and it is BERT-only** —
   constructed from `WordPieceTokenizer` + `BertEncoder` (`SentenceEmbedder.cs:29-30`). It cannot host a
   GGUF decoder. Reuse the SHAPE (`EmbedQuery`/`EmbedPassage`, `QueryPrefix`/`PassagePrefix`), never the type.

**The silent-cache mechanism, worth remembering in general form:** `RagService.TryReloadFromCache`
(`Demo/LocalAgentAspNetDemo/Rag/RagService.cs:206-254`) validates magic/version, `Dimension`, `SourceCount`
and per-file SHA-256. **None moves when embedding SEMANTICS change**, so a stale cache reloads cleanly and
every cosine is cross-space. A cache keyed on its INPUTS cannot detect a change in its PRODUCER.
`Sources/Mcp/McpRagIndex.cs` persists nothing and self-heals — same defect, different answer.

**Refused / deferred, with reasons:** `Encode` honouring `add_eos_token` by default (would append EOS to
every chat prompt; `ITokenizer.EndOfTextTokenId` already exists, so the embedder appends it instead);
an `DEVSEC0xx` analyzer banning `LastFinalHidden` (2 call sites — disproportionate); wiring the new
embedder to `/v1/embeddings` (concrete-type parameter + externally-fed endpoint = its own ADR and security
gate); refactoring the **three** copies of the final-norm arithmetic in `CachedGptStack.cs`
(`:345`, `:449-478`, `:618`) — structure and behaviour must not move together.

**Not verified by me:** every cosine figure (reported by `xc123-builder`, not reproduced); the
Qwen3-Embedding GGUF's own metadata; the instruction-prefix template; peak RAM for `quantize:false`
(≈2.4 GB is arithmetic from the 639,150,592 B file, not a measurement); Gemma-2 against any external
reference.
