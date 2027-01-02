# PFX plan

Started on 2027-01-02, on the owner's order ("the PFX, with X509").

## Goal

A program reads its signing certificate from a PFX file (PKCS #12) and its password, and the private key goes into a
`SecretVault` without a copy in ordinary memory on the way. Before, the guide told the user to convert the PFX with
OpenSSL into a key file that is not encrypted.

```csharp
using var vault = SecretVault.Create();
using var password = vault.Seal(passwordBytes);                       // UTF-8
using var invoice = new MicrosoftPfxReader().Read("invoice.pfx", password, vault);

var options = new PdfSigningOptions
{
    Certificate = invoice.Certificate,                                // X509Certificate2, public part
    PrivateKey = invoice.PrivateKey,                                  // SealedSecret
    AdditionalCertificates = invoice.AdditionalCertificates
};
```

## What was measured, and what it decides

A process read one PFX 24 times while four threads did other work. Then another process wrote a full dump of it, and a
search looked for the parts of the private key. The number is how often the exponent (RSA `d`) or the scalar (EC `d`)
was found. .NET 11.0.1, Windows 11 and Linux (glibc 2.43 and musl), one dump for each cell, 2027-01-02. The last row is zero in
each of 128 dumps with the final code: for each key type 32 on Windows, 16 on glibc and 16 on musl.

| How the PFX is read | Windows RSA / EC | glibc RSA / EC | musl RSA / EC |
|---|---|---|---|
| `X509CertificateLoader.LoadPkcs12` | 165 / 140 | 20 / 8 | 51 / 6 |
| the same, ephemeral and exportable, then export and `Seal` | 239 / 168 | 41 / 56 | 74 / 51 |
| `Pkcs12Info`, then `ImportEncryptedPkcs8PrivateKey`, export, `Seal` | 48 / 72 | 91 / 56 | 116 / 54 |
| `Pkcs12Info`, then `Pkcs8PrivateKeyInfo.DecryptAndDecode`, `Seal` | 48 / 48 | not measured | not measured |
| Bouncy Castle `Pkcs12Store`, export, `Seal` | 168 / 168 | 168 / 168 | 168 / 168 |
| decryption of the key bag into a wiped buffer of the library, `Seal` | 0 / 0 | 0 / 0 | 0 / 0 |
| the finished `MicrosoftPfxReader` and `BouncyCastlePfxReader`, AES and 3DES files, .NET 10 (Windows) and 11 | 0 / 0 | 0 / 0 | 0 / 0 |

Every ready-made way leaves the key behind, also the ones that never make a key object. So the library decrypts the key
bag itself, into a buffer of `SecretBytes`, and no library sees the decrypted key. The certificates are `X509Certificate2`
objects of `X509CertificateLoader.LoadCertificate`: they are public.

## Scope

- In: a PFX with password integrity (HMAC) and password privacy; one private key with its certificate, and the other
  certificates of the file. Keys of every type: the PKCS #8 bytes are not decoded beyond what finds the certificate.
- In: the two ways that real files are encrypted. PBES2 (PBKDF2 with HMAC-SHA-1, -256, -384, -512, and AES-CBC with 128,
  192 or 256 bits), which OpenSSL 3 and current Windows write. The old PBE of PKCS #12 with SHA-1 (3DES with three keys,
  and RC2 with 40 or 128 bits for the certificates), which Windows writes by default on many systems. Reading only.
- Out: writing a PFX. Nobody asked for it.
- Out: integrity or privacy by public key (RFC 7292, 4.1), and PBMAC1 (RFC 9579). Refused with
  `UnsupportedAlgorithmException`. PBMAC1 can follow when a file with it appears.
- Out: a PFX without a MAC. Refused: CBC without a MAC lets somebody change the file without a trace, and lets an error
  message work as an oracle.
- Out: a file with more than one private key. Refused, because the reader cannot know which one the caller means.
- Out: a key store of the system. A key there never comes into the program, and the certificate alone is enough.

## Standard and references

- RFC 7292 (PKCS #12), sections 4 and 5 for the structure, appendix B for the key derivation. RFC 8018 (PKCS #5) for
  PBES2 and PBKDF2. RFC 5958 and 5208 for the private key.
- The known answers of the key derivation of appendix B come from the test suites of OpenSSL and Go, and from files that
  OpenSSL and `keytool` write. The RFC has none.

## Public interface

Namespace `DevOnBike.Heimdall.Certificates`, folder `Sources/Main/Certificates/`.

- `Abstractions/IPfxReader`: `Read(byte[] pfx, ISecret password, SecretVault vault)` and
  `Read(string path, ISecret password, SecretVault vault)`. The password is its UTF-8 bytes; a secret of length 0 is "no
  password".
- `MicrosoftPfxReader` and `BouncyCastlePfxReader`.
- `PfxContents : IDisposable`: `Certificate`, `PrivateKey` (`SealedSecret`), `AdditionalCertificates`. `Dispose` disposes all.
- `InvalidPfxException : CryptographicException`: the file is damaged, is above a limit, has no key, or the password is
  wrong. One type, because a wrong password and a changed file cannot be told apart.

Both readers share `AbstractPfxReader`, which reads the structure, checks the limits and finds the certificate of the
key. A subclass supplies only the algorithms (derive a key, decrypt, compute the HMAC), as the PDF classes do. The reason is the same
too: two libraries that parse one file disagree on what it says.

## Threat model

The caller of a web application can let a user upload a PFX, so every byte of the file is hostile. The password can
be hostile with it.

| Input | What it could do | Limit or check |
|---|---|---|
| length of the file | memory | 1 MiB (`PfxLimits.MaxFileLength`), before a read of the file |
| iteration counts | processor time: one count can be 2 147 483 647 | read before the first derivation: 600 000 for one derivation (NSS writes that, and the default of .NET is 300 000), and 2 000 000 rounds for the file, where a key of two hash blocks costs its count two times. An older file of NSS with 3DES is above the second limit |
| length of the password | time in the derivation of appendix B, which hashes all of it for each key | 1024 bytes, `ArgumentException` |
| number of parts, each with its own count | the same | the total above, and 64 parts |
| length of a salt | time and memory in the derivation of appendix B | 1024 bytes |
| nesting, indefinite lengths | stack | `AsnReader` does not recurse; a `SafeContents` bag inside another is refused |
| number of certificates | memory, and time in `X509CertificateLoader` | 200 |
| several keys, several certificates for one key | the wrong identity | one key only; the certificate must have the public key of the private key |
| a key that is not of the certificate | a signature that nobody can verify, or a name that is not the signer's | RSA and EC: the public numbers that the private key states are compared; other types: `localKeyId`. Both are claims of the file, so this is no proof of possession, and `IPfxReader` says so: the check of the numbers would need an import, which leaves copies |
| changed content | a wrong key | the MAC is checked before anything is decrypted, in constant time |
| padding | an oracle | not reached before the MAC is correct |

## Secrets

- The password: opened into `SafeByteArray`, turned into UTF-16 big endian for appendix B in a second one.
- Each derived key (encryption, IV of the old PBE, MAC), each decrypted part, the private key: `SafeByteArray`.
- What stays: the objects of the platform or of Bouncy Castle that did the derivation can keep the derived key, and with
  the bytes of the file that key opens the private key. The guide says: the file and its password together are the
  key, so do not keep both in memory. Nobody measured how long the derived keys stay.

## Tests

- Known answers of appendix B (`Pkcs12KeyDerivationTests`) and of the PBES2 combinations.
- `Implementations_Compare_ShouldWork`: both readers give the same key bytes and certificates for files that .NET writes.
  For the fixtures both are compared with the hashes of OpenSSL.
- Files of other programs as fixtures (`PfxFixtures`): OpenSSL 3 (AES, 3DES, RC2), NSS (BER) and `keytool`, with the hashes that OpenSSL
  gives for their keys. Files that `Pkcs12Builder` of .NET, `X509Certificate2.Export` (the writer of the system on Windows) and `Pkcs12Store` of Bouncy Castle (BER) write in the test. RSA, EC, Ed25519 and ML-DSA keys. Throw-away keys only.
- The result signs a PDF, and the validator accepts it.
- Hostile input (`PfxHostileInputTests`): each limit from both sides, a wrong password, random
  damage before and after the MAC, truncation at each length, two keys, a foreign certificate, a missing MAC. Only the documented exceptions come out.
- `SecretWipeTests`: rows for a success, a wrong password, a failure after the key was decrypted.
- A dump test after reading, on Windows and Linux (`PfxKeyDumpTests`), in the form of `PdfSigningKeyDumpTests`.

## Gates

- `dotnet build Security.sln` without new warnings; all tests on both frameworks, on Linux with glibc and musl too.
- Each important test shown to fail when its check is removed.
- An independent attack review of the reader.
- The dump measurement above repeated with the final code.

## Stages

1. The derivation of appendix B and the decryption, both implementations, with known answers.
2. The reader: structure, limits, MAC, the choice of the certificate; the exception type; the hostile tests.
3. Wipe and dump tests, the guide (the console example without OpenSSL commands), `CHANGELOG.md`, `AGENTS.md`.

## Open questions

- A file with several private keys: refused now. If the owner needs one, `Read` can get a parameter for the thumbprint.
- The old PBE: accepted for reading, because Windows still writes it. The alternative is to refuse it and to tell the user how to
  convert the file.
