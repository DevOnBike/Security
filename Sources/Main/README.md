- chacha20 poly 1305 (pure .net + BouncyCastle - can be used interchanbly)
- xchacha20 poly 1305 algorithm (pure .net + BouncyCastle - can be used interchanbly)
- format preserving encryption (FPE using BouncyCastle)
- default (recommended) IRandom implementation
- `ProtectedSecret`: an `ISecret` that keeps a key in pages of the operating system between two uses and reports what the system gave (read its limits in the changelog)
- `SecretVault` and `SealedSecret`: any number of keys, each an `ISecret` that is encrypted in memory under one protected pre-key (read the limits in the changelog)
- hashers abstractions and implementation (for calculating digest and password hashers)
- PDF signing (PAdES-B-B style invisible signatures, pure .net `SignedCms` + BouncyCastle - can be used interchangeably)

## Security

Found a vulnerability? Report it privately: <https://github.com/DevOnBike/Security/security/advisories/new>.
Policy and supported versions: <https://github.com/DevOnBike/Security/blob/master/SECURITY.md>.
Conditions of secure use and other information for integrators:
<https://github.com/DevOnBike/Security/blob/master/compliance/cra/05-user-information.md>.

Security fixes: the 11.x line until December 2031, in its latest version. The 10.x and 0.0.x lines are not
supported: move to 11.2.0 or later, which also runs on .NET 10.

Changed in 11.2.0: PDF signature validation checks the certificate chain by default (`ValidateCertificateChain`),
so a self-signed signer is rejected unless it is listed in `TrustedCertificates`; and documents larger than
`MaxDocumentLength` (256 MiB by default) are refused. The key of the hybrid schemes (`HybridEncryptor`,
`PqcEnvelopedCryptoService`) is bound to the encapsulations: a ciphertext written by 11.2.0 or later cannot be read by
an earlier version, and earlier ciphertexts are still read unless `acceptLegacyKeyDerivation` is turned off.
