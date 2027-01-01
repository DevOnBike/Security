# Heimdall (DevOnBike.Security) — agent guide

Security building-blocks library for .NET (NuGet: `DevOnBike.Heimdall`). C#, multi-targets **net10.0;net11.0**.

## Commands

```bash
dotnet build Security.sln                 # build everything (both TFMs)
dotnet test Tests/Tests.csproj            # run all tests (xUnit, runs once per TFM)
dotnet test Tests/Tests.csproj -f net10.0 # single TFM when iterating
cd Sources/Benchmark && ./run.cmd         # BenchmarkDotNet (Release, net10.0)
```

## Layout

- `Sources/Main/` — the library (`DevOnBike.Heimdall` namespace root)
  - `Cryptography/` — ChaCha20-Poly1305 and XChaCha20-Poly1305 (each with a pure-.NET `Microsoft*` and a `BouncyCastle*` implementation, interchangeable through `Abstractions/IChaCha20Poly1305` / `IXChaCha20Poly1305`), AES-256-GCM pair (`IAesGcm`), AES-256-GCM-SIV (`IAesGcmSiv`, RFC 8452), Ascon-AEAD128 (`IAsconAead128`, SP 800-232), streaming AEAD pair (`IStreamingAead`, STREAM-style chunked AES-GCM over `Stream`s — wire format documented on `AbstractStreamingAesGcm`), AES-KW pair (`IKeyWrapper`), HKDF pair + SP 800-108 KDF (`IKeyDerivationFunction`), HPKE (`IHpke`, net11), `HChaCha20` (internal), `Abstractions/` + `Contracts/`
  - `FormatPreservingEncryption/` — FF1 (NIST SP 800-38G) via Bouncy Castle: `CreditCardFpe`, `EmailFpe`
  - `Hashing/` — SHA2-256 / SHA3-256 hashers, `Argon2idPasswordHasher` (recommended) + `Pbkdf2PasswordHasher`
  - `PostQuantumCryptography/` — ML-KEM (FIPS 203, `MlKemEncapsulation`; `CrystalsKyberEncapsulation` is the obsolete alias), ML-DSA (FIPS 204), SLH-DSA (FIPS 205), X25519, Ed25519 (RFC 8032), HSS/LMS (SP 800-208, stateful — `IStatefulSigner`), hybrid ECDH+ML-KEM enveloped encryption, generic `HybridEncryptor`/`HybridDecryptor` (EC or X25519 + KEM), Composite ML-KEM and HPKE wrappers (`#if NET11_0_OR_GREATER`, experimental SYSLIB5006/SYSLIB5009)
  - `PdfSigning/` — invisible PAdES-B-B style PDF signing (`IPdfSigner`): `AbstractPdfSigner` holds all PDF logic (xref parser `PdfStructure`/`PdfScanner`/`PdfStreamDecoder` (classic tables, xref streams, object streams, hybrid files), incremental update, `/ByteRange`), `MicrosoftPdfSigner` (`SignedCms`) and `BouncyCastlePdfSigner` only produce the detached CMS. Validation mirrors it: `IPdfSignatureValidator`, `AbstractPdfSignatureValidator` (finds signatures via `/AcroForm`, checks `/ByteRange`, signer binding, chains) with `MicrosoftPdfSignatureValidator` / `BouncyCastlePdfSignatureValidator` checking only the detached CMS. Plan and scope: `docs/pdf-signing-plan.md`
  - `Randomization/` — `IRandom`; `DefaultRandom` (recommended), `BouncyCastleRandom` (SP 800-90A CTR-DRBG)
- `Tests/` — xUnit; namespace `DevOnBike.Security.Tests`
- `Sources/Benchmark/` — BenchmarkDotNet console app
- `Sources/Analyzers/` — Roslyn analyzers of this repository (`HMD001`–`HMD005`, netstandard2.0); build-time only, not part of the package. Rules and procedure: `Sources/Analyzers/README.md`

## Conventions and invariants

- **Abstraction-first:** every new primitive ships behind an interface in `Abstractions/` (e.g. `IAesGcm`, `IKeyWrapper`, `IHpke`, `IEncapsulation`, `ISigner`, `IKeyDerivationFunction`), designed so it can be implemented both with pure .NET (`Microsoft*`) and Bouncy Castle (`BouncyCastle*`). Ship both implementations where both stacks support the algorithm, keep them byte-compatible, and pin that with an `Implementations_Compare_ShouldWork` test. Where only one stack supports it today (e.g. HPKE is .NET 11-only, Argon2id is BC-only), the interface still goes in first.

- **Package versions live only in `Directory.Packages.props`** (Central Package Management). Never put `Version=` on a `PackageReference`. Microsoft packages (`Microsoft.AspNetCore.DataProtection`, `Microsoft.Extensions.Options`, `System.Security.Cryptography.Pkcs`) have one version **per target framework** there (10.0.x for `net10.0`, 11.0.x for `net11.0`), so the published package never makes a .NET 10 consumer pull the 11.x line; update both groups together.
- **Wire format for AEAD payloads is `nonce + tag + ciphertext`** (see `AbstractChaCha20Poly1305` / `AbstractXChaCha20Poly1305`). Both implementations of an algorithm must stay byte-compatible — `*_Compare_ShouldWork` tests enforce it.
- **Never change crypto primitives without known-answer tests.** `HChaCha20` is pinned to the IETF test vector (draft-irtf-cfrg-xchacha §2.2.1) in `Tests/Cryptography/HChaCha20Tests.cs`; HChaCha20 deliberately has **no final state addition** (unlike the ChaCha20 block function) — this was once a real bug, do not "fix" it back.
- **Password hashing defaults are OWASP-aligned** (600 000 PBKDF2-HMAC-SHA256 iterations, 32-byte salt). `Verify` must keep rejecting iteration counts outside `[MinIterationsOnVerify, MaxIterationsOnVerify]` (downgrade/DoS protection) and keep using `CryptographicOperations.FixedTimeEquals`.
- **ChaCha20-Poly1305 (96-bit nonce) is limited to ~2³² messages per key** with random nonces; XChaCha20-Poly1305 is the high-volume option. Keep this documented on the classes.
- Secrets in memory: wrap key material in `SafeByteArray` / `SafeByteSpan` (zeroed on dispose); keys come in as `ISecret` (ASP.NET Core Data Protection) and are filled into temporary buffers, never stored. For a new key buffer use `SafeByteArray.Create(length)` — it allocates on the Pinned Object Heap, so the wipe on dispose is reliable without `fixed`.
- `ISigner.VerifySignature` takes `(data, signature, publicKey)` — verification must hash the message and must use the public key. Keys travel as DER (PKCS#8 PrivateKeyInfo / SubjectPublicKeyInfo) in `Content`.
- `PqcEnvelopedCryptoService` uses ephemeral-static ECDH (fresh EC key pair per message, stored in `ClassicalEncapsulation`) + ML-KEM, combined per SP 800-56C Rev. 2. Do not replace the ephemeral key with a static self-agreement.
- **The key of both hybrid schemes is bound to the encapsulations since 11.2.0** (`HybridKeyAgreement.BindingInfo`: label || SHA-256 of the length-prefixed classical and PQC encapsulations, in the HKDF info of `HybridEncryptor` and in the KDF context of `PqcEnvelopedCryptoService`). Do not take the binding out and do not change its layout or labels: that is a format change. Ciphertexts of earlier versions are read through one fallback attempt with the earlier derivation (`acceptLegacyKeyDerivation`, on by default); `Tests/Pqc/HybridLegacyVectors.cs` holds real output of the earlier code and must keep decrypting. On the recipient side the ephemeral key is hostile input: every defect of it is a `CryptographicException` (`HybridKeyAgreement.Agree`), while errors of the caller's own key keep their types. `Tests/Pqc/HybridKeyBindingTests.cs` pins all of this; `Tests/Pqc/PqcEnvelopeExtensionTests.cs` pins which protected virtual of `PqcEnvelopedCryptoService` makes the key of a new envelope (`DeriveKey(byte[], byte[])`) and which only read earlier envelopes (`DeriveKey(byte[])`, `CreateLegacyKeyWrappingKeyForDecryption`).
- `InternalsVisibleTo` is `DevOnBike.Security.Tests` (the test assembly name) — tests may use internals like `HChaCha20`.
- `Sha3256` (pure .NET SHA3) throws on older Windows; use `Sha3256Facade` to pick a working implementation per platform.
- **FF1 domain floor:** `AbstractFormatPreservingEncryption` rejects inputs with radix^length < 1 000 000 (SP 800-38G; 6 digits minimum at radix 10). FF1 is pinned to the NIST FF1-AES128 known-answer samples in `Tests/FormatPreservingEncryption/FpeTests.cs`.
- The library compiles **without `unsafe`** — pinning comes from `SafeByteArray.Create` (Pinned Object Heap), not `fixed`. Don't reintroduce `AllowUnsafeBlocks`.
- **HSS/LMS is stateful** (`IStatefulSigner`): `CreateSignature` consumes a one-time key and returns `UpdatedPrivateKey`, which the caller must persist atomically before releasing the signature. Never adapt it to the stateless `ISigner` interface — that would guarantee one-time-key reuse. Keys use the RFC 8554 binary encodings, not PKCS#8/SPKI.
- **PDF signing is an incremental update and must be the last step on a document.** Encrypted files and DocMDP-level-1 certified documents are rejected (`NotSupportedException`); existing `/AcroForm` (direct or indirect, with indirect `/Fields`/`/Annots` arrays) is extended and `/SigFlags` raised to 3, and a free `SignatureN` field name is chosen automatically. The signature is detached CMS with `signingCertificateV2` and deliberately **no signing-time attribute** (time goes in `/M`). Stream/path signing is streaming: `PdfBytes` reads the input through a 64-page cache (non-seekable input is spooled to a temp file), the original is copied and hashed in 64 KB chunks, and both signers sign a **digest** (`CreateDetachedSignature(byte[] digest, …)`) — `MicrosoftPdfSigner` therefore assembles the CMS by hand (SignedCms insists on digesting the content itself), `BouncyCastlePdfSigner` overrides the digest attribute. Offsets are `int` (2 GB limit). Validation (`IPdfSignatureValidator`) still holds the document in memory; `PdfValidationOptions.MaxDocumentLength` (256 MiB by default, `PdfLimits.DefaultMaxDocumentLength`) bounds what all three `Validate` overloads read, and a stream's claimed length is never believed (`ReadBounded`). Both signers must emit identical documents except for `/Contents` — `PdfSignerTests.Implementations_Compare_ShouldWork` enforces it. Signing a linearized file keeps it valid but it is no longer "fast web view".
- **Visible signature:** `PdfSigningOptions.Appearance` adds a widget `/Rect` plus an `/AP /N` Form XObject (`PdfAppearanceWriter`, standard Helvetica/WinAnsi, text folded by `Fold`). Object numbers of one update are signature, widget, [appearance], [xref stream] — keep `trailerSize` in `AbstractPdfSigner.Prepare` consistent when adding objects. Page `/Rotate` is not compensated.
- **Timestamps (RFC 3161):** `ITimestampClient` (`AbstractTimestampClient` = HTTP transport, `MicrosoftTimestampClient`/`BouncyCastleTimestampClient` encode the request and check the response) stamps the digest of the CMS signature *value* (`AbstractPdfSigner.GetSignatureValue`); the token is stored as the unsigned attribute `id-aa-signatureTimeStampToken` (`AddSignatureTimestamp`). Tests use `FakeTimestampAuthority` (an in-process `HttpMessageHandler`); its `Time` must lie inside its certificate's validity or BC answers with a rejection. `PdfSignatureFormat.CadesDetached` only changes `/SubFilter`.
- **Untrusted input is a threat model, not an afterthought.** Anything that parses or validates data from outside (PDFs, wire formats, password records) gets a threat-model pass and hostile-input tests *while it is written*, and an independent read-only review before it is called done: nesting/recursion limits, allocation and decompression budgets, lying counts/lengths/offsets, integer overflow, malformed encodings, amplification (re-parsing the same object), and only documented exception types escaping (`FormatException`/`NotSupportedException` for PDF). `Tests/PdfSigning/HostileInputTests.cs` is the model, including a seeded random-damage test; a new test there must fail on the code it is meant to protect. Limits live in `PdfLimits`. A validator's `IsValid` must never be true for a document whose bytes are not all accounted for (`ApplyDocumentPolicy`), and a document must not trigger network access (`DisableCertificateDownloads`). **`PdfValidationOptions.ValidateCertificateChain` is on by default since 11.2.0** (a self-signed signer is not valid unless it is in `TrustedCertificates`); integrity-only validation is the explicit opt-out, so tests that sign with the self-signed test certificates pass `TestPdf.IntegrityOnly`. Do not turn the default back off.
- **`CHANGELOG.md` lists what a caller can see.** A change of a default, a format, an exception type or a public member goes into the section of the version under "Read before you update", in the same commit; `PackageReleaseNotes` in `Sources/Main/Main.csproj` carries the short form.
- **A document must not trigger network access:** `Tests/PdfSigning/NoNetworkAccessTests.cs` signs with a certificate that names a loopback listener for its issuer, its revocation list and OCSP, and requires zero connections with default options; each of its two "no request" tests has a control that does reach the listener.
- **The rules of `Sources/Analyzers` are errors in `Sources/Main`** (`WarningsAsErrors` in `Main.csproj`): `async void`, a thread that blocks on a task, an interpolated string that depends on the culture of the machine, a new exception without the caught one, `default` that is not `null` in a nullable value type. Correct the code; a pragma needs the reason in a comment. A new rule gets tests in `Tests/Analyzers/AnalyzersTests.cs` for the shapes that must report and for the correct shapes that must stay silent. The analyzer project must stay out of the package: `ReferenceOutputAssembly="false"` and `PrivateAssets="all"` on the reference. Do not raise `Microsoft.CodeAnalysis.CSharp` above the compiler of the oldest SDK in use (CS9057 makes every rule silent).
- KATs pinned in tests: HChaCha20 (IETF draft), FF1 (NIST samples), HKDF (RFC 5869), AES-KW (RFC 5649), AES-GCM-SIV (RFC 8452), Ed25519 (RFC 8032).

## Agent tooling (`.claude/`)

Rules live in this file; the files under `.claude/` only apply them. Keep them about this repository: every
path and command they name must exist here.

- `agents/` — read-only roles run as subagents: `reviewer` (diff against the invariants above),
  `hostile-input-reviewer` (attacker's pass over parsers and validators), `verifier` (do the tests prove the
  claim), `packages-update` (NuGet survey), `leak-scan` (before a push to this public repository),
  `compliance` (the evidence folder under `compliance/`, `SECURITY.md`, CI hygiene; the only one that writes,
  and never product code).
- `commands/` — `/check` (build both frameworks, run all tests), `/bench <filter>` (BenchmarkDotNet).
- `skills/` — procedures: `new-primitive` (interface, two implementations, known-answer and compare tests),
  `fuzz-input` (hostile-input corpus), `mutate` (prove a test can fail), `spec` (plan in `docs/` before code),
  `nuget-update`, and the generic test audits (`assertion-quality`, `test-anti-patterns`, `test-gap-analysis`,
  `coverage-analysis`, with `test-analysis-extensions` as their .NET lookup table and the list of this
  repository's test conventions). These five come from the public `dotnet/skills` repository (MIT); their notice
  is `skills/THIRD-PARTY-NOTICES.md`, and it must stay with them.
- `settings.json` — shared settings: it selects the output style below for each clone. Keep permissions and
  everything of one machine in the local file.
- `output-styles/` — `asd-ste-100`: replies to the operator in Simplified Technical English (short sentences, active
  voice, one word for one meaning). It governs prose to the operator only, never code, file contents, commit messages
  or quoted output.
- Local, untracked: `.claude/settings.local.json`. Nothing under `.claude/` may contain machine paths,
  personal data or material from another project.

## Git

- Main branch: `master`. Long-running feature branches: `hashers` (refactor into `Abstractions/` folders), `net10` (source of the current structure).
- CI: `.github/workflows/build.yml` (Linux/Windows, coverage → Codecov; the macOS job is switched off with `if: false` since 2026-12-22 because GitHub's macOS runners did not pick it up), `cra-evidence.yml` (SBOM, dependency scan, test report), `publish-nuget.yml` (manual dispatch).
