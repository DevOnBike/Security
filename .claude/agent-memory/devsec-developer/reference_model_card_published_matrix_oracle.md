---
name: model-card-published-matrix-oracle
description: A HuggingFace model card often publishes exact expected similarity numbers — a free third-party oracle that needs no PyTorch and settles disputes llama.cpp cannot.
metadata:
  type: reference
---

**A model card's usage block frequently prints its own expected output, and that is an oracle sharing
nothing with llama.cpp or with us.** Found 2026-08-27 on `XC-123`.

`Qwen/Qwen3-Embedding-0.6B`'s `transformers` block ends with
`# [[0.7645568251609802, 0.14142508804798126], [0.13549736142158508, 0.5999549627304077]]` for four named
texts. Reproducing it end to end exercised the query prefix, last-token pooling, the appended EOS and L2
normalisation at once. Measured worst deviation **0.000988** (Q8_0 file, `quantize:false`) against a
full-precision PyTorch reference — **and 0.106111 with the EOS omitted**, which is what settled a question
llama.cpp could not: both engines appended EOS, so they agreed with each other either way.

**Fetch the model's own machine-read config, not the prose.** `config_sentence_transformers.json`
(`prompts.query` / `prompts.document`), `1_Pooling/config.json` (`pooling_mode_lasttoken`) and
`modules.json` (a trailing `Normalize` module) are what sentence-transformers actually applies. The prose
card contradicted them: its TEI `curl` example shows `Query: ` with a space, its Python helper and the
config both emit `Query:` with none. **`tokenizer_config.json` had no `add_eos_token` key at all** while
the GGUF sets `tokenizer.ggml.add_eos_token=true` — so the HF and GGUF token streams differ on paper, and
only the published matrix says which one the model was trained for.

`llama-embedding.exe` facts learned the same day: **`--version` writes to STDERR** (reading only stdout
returns an empty string and silently writes a blank provenance field); `--pooling none` emits one vector
per token, which turns "the mean is worse" into "position k is worse"; `--embd-normalize -1` disables
normalisation; and `-f` splits the file on newlines into separate sequences, so a prompt containing a
newline cannot be fed that way.

Related: [[test-output-and-anchors]], [[mutate-verdict-false-escaped]].
