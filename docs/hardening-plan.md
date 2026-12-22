# Hardening plan: 11.2.0 and what follows

Origin: an external, read-only review of master after the 11.1.0 release (PDF signing, symmetric crypto, hashing, PQC, CI). Work happens on branch `hardening_11_1_1`, one commit per stage, pushed to that branch only. Nothing is merged or published without an explicit go-ahead.

## Ground rules

- Hostile-input tests are written first (they must fail on the current code), then the fix, then a green run on net10.0 and net11.0.
- Every parser or validator failure on malformed input ends in `FormatException` (PDF) or a documented exception; never StackOverflow, OutOfMemory or a raw IndexOutOfRange.
- Limits live in one internal place (`PdfLimits`) so they can later be exposed through an options type.
- Behaviour changes that can flip a verdict are listed in the release notes.
- A fresh read-only review of the diff runs before anything is called done.

## Stage 1: PDF hardening (version 11.2.0)

- Recursion depth limit (64) in `PdfScanner` for arrays and dictionaries.
- `/Size` becomes max(trailer /Size, highest known object number + 1), so a lying trailer cannot make the signer overwrite objects.
- `/M` date parsing: ASCII digits only, FormatException handled, so a crafted date yields "invalid", not an exception.
- Padding after the DER in `/Contents` must be zero, otherwise the signature is reported invalid.
- Chain building: `DisableCertificateDownloads` on by default (no AIA fetches from untrusted files), explicit opt-in option, URL retrieval timeout.
- Total decompression budget per document; `/N` and xref-stream entry counts checked against the data and `/Size`; object-parse cache so repeated references cannot amplify work; cap on the number of signatures validated.
- Checked arithmetic for offsets and lengths read from the file; malformed input surfaces as FormatException.
- Stricter `IsValid`: a signature is invalid when unsigned content follows the last signature. Earlier signatures stay valid when later signatures cover the rest. `CoversWholeDocument` keeps its meaning.
- Policy against weak algorithms: SHA-1/MD5 digests and RSA below 2048 bits are errors unless the caller opts in. `signingCertificateV2` becomes mandatory for `ETSI.CAdES.detached`.
- Signer certificate purpose: key usage and extended key usage must allow document signing, with an opt-out.
- Signing side: temp and spool files created owner-only on Unix, in-place signing keeps the original file mode, DocMDP level-1 detection parses the dictionaries instead of a regex, `/Rect` uses the invariant PDF number writer with clamped coordinates, `FieldName` rejects `.`.
- Documentation: `Sign(Stream, Stream)` may leave partial output on failure, so use the path overload when atomicity matters.
- Tests: new hostile-input suite (deep nesting, huge counts and lengths, overflowing offsets, cycles, Unicode digits, trailing data after the DER, SHA-1 and RSA-1024 signatures, appended unsigned revision, lying /Size, decompression bombs).
- `AGENTS.md` gets the hostile-input convention; README and release notes describe the `IsValid` change.

## Stage 2: hashers and EmailFpe

- PBKDF2: cap the hash and salt length on verify, validate options in the constructor and check creation values against the verify bounds.
- Argon2id: verify bounds derived from the configured parameters instead of 1 GiB, same length caps, catch only parse and format exceptions so OutOfMemory propagates, validate options.
- EmailFpe: split on the last `@` instead of `MailAddress`, so any output of the cipher can be decrypted; opt-in host-case normalisation for the tweak; the alphabet and existing ciphertexts stay unchanged; document that FPE is unauthenticated.
- Tests for each of the above, including records an attacker or a config change could produce.

## Added on 2026-12-22 (version 11.2.0, owner's decisions)

- Done in 11.2.0: `PdfValidationOptions.ValidateCertificateChain` defaults to `true`. With default options a signature whose certificate does not chain to `TrustedCertificates` (or the operating system's trust store) is invalid; integrity-only validation is the explicit opt-out. Revocation checking stays off by default.
- Done in 11.2.0: `PdfValidationOptions.MaxDocumentLength` (default 256 MiB, `PdfLimits.DefaultMaxDocumentLength`) bounds the document for all three `Validate` overloads; a larger document raises `FormatException`.

Version 11.2.0 is not released.

## Queued after stages 1 and 2 (each needs its own go-ahead)

- AAD and a versioned wire format in the AEAD interfaces. This changes public interfaces, so it is a major version (12.0) and needs a design decision first.
- X-Wing (ML-KEM-768 + X25519) as a ciphertext-bound hybrid combiner, context strings for ML-DSA and SLH-DSA, and ciphertext binding plus expected-AAD in the enveloped service.
- PDF: signing through a digest callback (HSM, KMS), PAdES-B-LT, DocMDP and FieldMDP evaluation, resource limits in one public options type (the document size limit is done in 11.2.0, see above; the other limits stay internal), streaming validation.
- Test vectors: NIST ACVP for ML-KEM, ML-DSA and SLH-DSA, RFC 9106 for Argon2id, RFC and Wycheproof vectors for the AEAD pairs, and a fuzz harness for the PDF parser.

## Separate from code (the owner's decisions)

- Branch protection on `master`, the default `GITHUB_TOKEN` permission (currently write), and what to do with the other project's agents tracked in `.claude/`.
- Workflow hardening I can do on request: explicit `permissions`, a safer publish workflow, actions pinned by SHA, `dependabot.yml`, `SECURITY.md`.

## Open points to confirm

- Decided on 2026-12-22: the stricter `IsValid` and the weak-algorithm default ship as 11.2.0, not as a patch release.
- Should the EmailFpe host-case normalisation stay opt-in (compatible with stored data)?
