using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using DevOnBike.Heimdall.Certificates.Abstractions;
using DevOnBike.Heimdall.Exceptions;
using DevOnBike.Heimdall.Primitives;
using Microsoft.AspNetCore.DataProtection;

namespace DevOnBike.Heimdall.Certificates
{
    /// <summary>
    /// The structure of a PFX file (RFC 7292), its limits, its MAC and the choice of the certificate. A subclass supplies the
    /// algorithms only, so both readers say the same about one file.
    /// </summary>
    /// <remarks>
    /// The private key is decrypted into a buffer of this library and nowhere else. Do not give it to an import, and do not
    /// replace this class by <c>X509CertificateLoader.LoadPkcs12</c>, <c>Pkcs12Info</c> with <c>Pkcs8PrivateKeyInfo</c> or
    /// <c>Pkcs12Store</c> of Bouncy Castle: each of them left the key in ordinary memory in each dump that was searched
    /// (the table is in <c>docs/pfx-plan.md</c>).
    /// </remarks>
    public abstract class AbstractPfxReader : IPfxReader
    {
        private static readonly Asn1Tag Explicit = new(TagClass.ContextSpecific, 0);

        private protected AbstractPfxReader()
        {
        }

        /// <summary>The key derivation of PKCS #12 (RFC 7292, appendix B.2) for a password in its big-endian form.</summary>
        private protected abstract void DeriveKey(PfxKeyPurpose purpose, HashAlgorithmName hash, ReadOnlySpan<byte> password, ReadOnlySpan<byte> salt, int iterations, Span<byte> key);

        /// <summary>PBKDF2 (RFC 8018) with HMAC over <paramref name="hash"/>.</summary>
        private protected abstract void DerivePbkdf2Key(HashAlgorithmName hash, ReadOnlySpan<byte> password, ReadOnlySpan<byte> salt, int iterations, Span<byte> key);

        /// <summary>HMAC of <paramref name="data"/>.</summary>
        private protected abstract void ComputeMac(HashAlgorithmName hash, ReadOnlySpan<byte> key, ReadOnlySpan<byte> data, Span<byte> mac);

        /// <summary>
        /// CBC decryption of whole blocks into <paramref name="plaintext"/>, with the padding left in place. It makes no other copy
        /// of the plaintext.
        /// </summary>
        private protected abstract void Decrypt(PfxCipher cipher, ReadOnlySpan<byte> key, ReadOnlySpan<byte> initializationVector, ReadOnlySpan<byte> ciphertext, Span<byte> plaintext);

        /// <inheritdoc />
        public PfxContents Read(string path, ISecret password, SecretVault vault)
        {
            ArgumentException.ThrowIfNullOrEmpty(path);

            using var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read, bufferSize: 0);

            InvalidPfxException.ThrowIfTooLong(file.Length > PfxLimits.MaxFileLength);

            // wiped after the read: a file can hold a private key that is not encrypted
            using var pfx = SafeByteArray.Create((int)file.Length);

            file.ReadExactly(pfx.Span);

            return Read((byte[])pfx, password, vault);
        }

        /// <inheritdoc />
        public PfxContents Read(byte[] pfx, ISecret password, SecretVault vault)
        {
            ArgumentNullException.ThrowIfNull(pfx);
            ArgumentNullException.ThrowIfNull(password);
            ArgumentNullException.ThrowIfNull(vault);

            InvalidPfxException.ThrowIfTooLong(pfx.Length > PfxLimits.MaxFileLength);

            if (password.Length > PfxLimits.MaxPasswordLength)
            {
                throw new ArgumentException($"The password is longer than {PfxLimits.MaxPasswordLength} bytes.", nameof(password));
            }

            using var utf8 = SafeByteArray.Create(password.Length);
            using var bigEndian = SafeByteArray.Create(PfxPassword.MaxBigEndianLength(password.Length));

            password.Fill(utf8);

            if (PfxPassword.Encode(utf8.ReadOnlySpan, bigEndian.Span) is not int length)
            {
                throw new ArgumentException("The password must be its UTF-8 bytes.", nameof(password));
            }

            try
            {
                return ReadFile(pfx, new PfxPassword(utf8.ReadOnlySpan, bigEndian.ReadOnlySpan[..length]), vault);
            }
            catch (AsnContentException exception)
            {
                throw InvalidPfxException.Damaged(exception);
            }
        }

        // PFX ::= SEQUENCE { version INTEGER {v3(3)}, authSafe ContentInfo, macData MacData OPTIONAL }
        private PfxContents ReadFile(ReadOnlyMemory<byte> pfx, PfxPassword password, SecretVault vault)
        {
            var file = new AsnReader(pfx, AsnEncodingRules.BER).ReadSequence();

            InvalidPfxException.ThrowIfDamaged(!file.TryReadInt32(out var version) || version != 3);

            var authenticated = file.ReadSequence();
            var contentType = authenticated.ReadObjectIdentifier();

            if (contentType != PfxOids.Data)
            {
                throw UnsupportedAlgorithmException.PfxProtection(contentType); // integrity by a signature
            }

            var content = authenticated.ReadSequence(Explicit);

            using var safe = SafeByteArray.Create(content.PeekContentBytes().Length);

            var length = ReadOctets(content, safe.Span, null);
            var budget = new PfxWorkBudget();

            InvalidPfxException.ThrowIfNoMac(!file.HasData);

            password = CheckMac(file.ReadSequence(), safe.ReadOnlySpan[..length], password, budget);

            // AuthenticatedSafe ::= SEQUENCE OF ContentInfo
            var parts = new AsnReader(((byte[])safe).AsMemory(0, length), AsnEncodingRules.BER).ReadSequence();

            using var findings = new PfxFindings();

            for (var count = 1; parts.HasData; count++)
            {
                InvalidPfxException.ThrowIfTooManyParts(count > PfxLimits.MaxParts);

                ReadPart(parts.ReadSequence(), password, budget, vault, findings);
            }

            return findings.ToContents();
        }

        // MacData ::= SEQUENCE { mac DigestInfo, macSalt OCTET STRING, iterations INTEGER DEFAULT 1 }
        private PfxPassword CheckMac(AsnReader macData, ReadOnlySpan<byte> content, PfxPassword password, PfxWorkBudget budget)
        {
            var digest = macData.ReadSequence();
            var mac = new PfxMac(PfxEncryptionScheme.ReadHash(digest.ReadSequence().ReadObjectIdentifier()), digest.ReadOctetString(),
                PfxEncryptionScheme.ReadSalt(macData), macData.HasData ? PfxEncryptionScheme.ReadIterations(macData) : 1);

            if (IsRight(mac, content, password, budget))
            {
                return password;
            }

            InvalidPfxException.ThrowIfMacIsWrong(!password.Utf8.IsEmpty || !IsRight(mac, content, password.WithoutText, budget));

            return password.WithoutText;
        }

        private bool IsRight(PfxMac mac, ReadOnlySpan<byte> content, PfxPassword password, PfxWorkBudget budget)
        {
            var hashLength = PfxEncryptionScheme.HashLength(mac.Hash);

            budget.Derive(mac.Iterations, hashLength, hashLength);

            using var key = SafeByteArray.Create(hashLength);
            using var actual = SafeByteArray.Create(hashLength);

            DeriveKey(PfxKeyPurpose.Mac, mac.Hash, password.BigEndian, mac.Salt, mac.Iterations, key.Span);
            ComputeMac(mac.Hash, key.ReadOnlySpan, content, actual.Span);

            return CryptographicOperations.FixedTimeEquals(actual.ReadOnlySpan, mac.Value);
        }

        // ContentInfo ::= SEQUENCE { contentType, content [0] EXPLICIT ANY }
        private void ReadPart(AsnReader part, PfxPassword password, PfxWorkBudget budget, SecretVault vault, PfxFindings findings)
        {
            var contentType = part.ReadObjectIdentifier();
            var content = part.ReadSequence(Explicit);

            if (contentType == PfxOids.Data)
            {
                using var bags = SafeByteArray.Create(content.PeekContentBytes().Length);

                ReadBags(((byte[])bags).AsMemory(0, ReadOctets(content, bags.Span, null)), password, budget, vault, findings);

                return;
            }

            if (contentType != PfxOids.EncryptedData)
            {
                throw UnsupportedAlgorithmException.PfxProtection(contentType); // encryption for a public key
            }

            // EncryptedData ::= SEQUENCE { version, SEQUENCE { contentType, AlgorithmIdentifier, [0] IMPLICIT OCTET STRING } }
            var encryptedData = content.ReadSequence();

            encryptedData.ReadInteger();

            var encrypted = encryptedData.ReadSequence();

            InvalidPfxException.ThrowIfDamaged(encrypted.ReadObjectIdentifier() != PfxOids.Data);

            var algorithm = encrypted.ReadSequence();
            var ciphertext = new byte[encrypted.PeekContentBytes().Length];
            var length = ReadOctets(encrypted, ciphertext, Explicit);

            using var plaintext = SafeByteArray.Create(length);

            var plaintextLength = DecryptPart(algorithm, ciphertext.AsSpan(0, length), password, budget, plaintext.Span);

            ReadBags(((byte[])plaintext).AsMemory(0, plaintextLength), password, budget, vault, findings);
        }

        // SafeContents ::= SEQUENCE OF SafeBag { bagId, bagValue [0] EXPLICIT ANY, bagAttributes SET OF PKCS12Attribute OPTIONAL }
        private void ReadBags(ReadOnlyMemory<byte> safeContents, PfxPassword password, PfxWorkBudget budget, SecretVault vault, PfxFindings findings)
        {
            var bags = new AsnReader(safeContents, AsnEncodingRules.BER).ReadSequence();

            while (bags.HasData)
            {
                var bag = bags.ReadSequence();
                var type = bag.ReadObjectIdentifier();
                var value = bag.ReadSequence(Explicit);
                var localKeyId = bag.HasData ? ReadLocalKeyId(bag.ReadSetOf()) : null;

                switch (type)
                {
                    case PfxOids.CertificateBag:
                        ReadCertificate(value.ReadSequence(), localKeyId, findings);
                        break;

                    case PfxOids.ShroudedKeyBag:
                        ReadShroudedKey(value.ReadSequence(), localKeyId, password, budget, vault, findings);
                        break;

                    case PfxOids.KeyBag:
                        findings.ExpectFirstKey();
                        Keep(value.ReadEncodedValue(), localKeyId, vault, findings);
                        break;

                    case PfxOids.SafeContentsBag:
                        throw InvalidPfxException.NestedContents(); // it could hold a second key

                    // a revocation list, a secret of another kind: nothing that a caller gets
                }
            }
        }

        // CertBag ::= SEQUENCE { certId, certValue [0] EXPLICIT OCTET STRING }
        private static void ReadCertificate(AsnReader bag, byte[]? localKeyId, PfxFindings findings)
        {
            if (bag.ReadObjectIdentifier() != PfxOids.X509Certificate)
            {
                return;
            }

            var encoded = bag.ReadSequence(Explicit).ReadOctetString();

            X509Certificate2? certificate = null;

            try
            {
                certificate = X509CertificateLoader.LoadCertificate(encoded);

                // the public key here too: a library can accept a certificate and refuse to read its key
                findings.Add(new PfxCertificate(certificate, certificate.GetPublicKey(), localKeyId));
            }
            catch (CryptographicException exception) when (exception is not InvalidPfxException)
            {
                certificate?.Dispose();

                throw InvalidPfxException.DamagedCertificate(exception);
            }
        }

        // EncryptedPrivateKeyInfo ::= SEQUENCE { AlgorithmIdentifier, encryptedData OCTET STRING }
        private void ReadShroudedKey(AsnReader bag, byte[]? localKeyId, PfxPassword password, PfxWorkBudget budget, SecretVault vault, PfxFindings findings)
        {
            findings.ExpectFirstKey();

            var algorithm = bag.ReadSequence();
            var ciphertext = bag.ReadOctetString();

            using var plaintext = SafeByteArray.Create(ciphertext.Length);

            var length = DecryptPart(algorithm, ciphertext, password, budget, plaintext.Span);

            Keep(((byte[])plaintext).AsMemory(0, length), localKeyId, vault, findings);
        }

        private static void Keep(ReadOnlyMemory<byte> pkcs8, byte[]? localKeyId, SecretVault vault, PfxFindings findings)
        {
            var publicKey = PfxPublicKey.Read(pkcs8); // before the seal: it refuses bytes that are no private key

            findings.Add(new PfxPrivateKey(vault.Seal(pkcs8.Span), localKeyId, publicKey));
        }

        // PKCS12Attribute ::= SEQUENCE { attrId, attrValues SET OF ANY }
        private static byte[]? ReadLocalKeyId(AsnReader attributes)
        {
            byte[]? localKeyId = null;

            while (attributes.HasData)
            {
                var attribute = attributes.ReadSequence();

                if (attribute.ReadObjectIdentifier() == PfxOids.LocalKeyId)
                {
                    localKeyId ??= attribute.ReadSetOf().ReadOctetString();
                }
            }

            return localKeyId;
        }

        /// <summary>Decrypts one part and returns the length of its content without the padding.</summary>
        private int DecryptPart(AsnReader algorithm, ReadOnlySpan<byte> ciphertext, PfxPassword password, PfxWorkBudget budget, Span<byte> plaintext)
        {
            var scheme = PfxEncryptionScheme.Read(algorithm);
            var hashLength = PfxEncryptionScheme.HashLength(scheme.Hash);

            InvalidPfxException.ThrowIfDecryptionFailed(ciphertext.IsEmpty || ciphertext.Length % scheme.BlockLength != 0);

            budget.Derive(scheme.Iterations, scheme.KeyLength, hashLength);

            using var key = SafeByteArray.Create(scheme.KeyLength);
            using var initializationVector = SafeByteArray.Create(scheme.BlockLength);

            if (scheme.InitializationVector is not null)
            {
                DerivePbkdf2Key(scheme.Hash, password.Utf8, scheme.Salt, scheme.Iterations, key.Span);
                scheme.InitializationVector.CopyTo(initializationVector.Span);
            }
            else
            {
                budget.Derive(scheme.Iterations, scheme.BlockLength, hashLength);

                DeriveKey(PfxKeyPurpose.Encryption, scheme.Hash, password.BigEndian, scheme.Salt, scheme.Iterations, key.Span);
                DeriveKey(PfxKeyPurpose.InitializationVector, scheme.Hash, password.BigEndian, scheme.Salt, scheme.Iterations, initializationVector.Span);
            }

            Decrypt(scheme.Cipher, key.ReadOnlySpan, initializationVector.ReadOnlySpan, ciphertext, plaintext);

            return LengthWithoutPadding(plaintext, scheme.BlockLength);
        }

        /// <summary>The padding of PKCS #7. Its answer helps nobody: the MAC of the file is right before anything is decrypted.</summary>
        private static int LengthWithoutPadding(ReadOnlySpan<byte> plaintext, int blockLength)
        {
            var padding = plaintext[^1];

            InvalidPfxException.ThrowIfDecryptionFailed(padding == 0 || padding > blockLength || plaintext[^padding..].ContainsAnyExcept(padding));

            return plaintext.Length - padding;
        }

        /// <summary>Copies an octet string, which BER lets a program write in pieces, and returns its length.</summary>
        private static int ReadOctets(AsnReader reader, Span<byte> destination, Asn1Tag? tag)
        {
            // the destination has the length of the encoding, so it is never too short
            InvalidPfxException.ThrowIfDamaged(!reader.TryReadOctetString(destination, out var written, tag));

            return written;
        }
    }
}
