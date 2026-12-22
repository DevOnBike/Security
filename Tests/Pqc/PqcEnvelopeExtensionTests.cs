using System.Security.Cryptography;
using System.Text;
using DevOnBike.Heimdall.Cryptography;
using DevOnBike.Heimdall.Cryptography.Abstractions;
using DevOnBike.Heimdall.Cryptography.Contracts;
using DevOnBike.Heimdall.PostQuantumCryptography;
using DevOnBike.Heimdall.PostQuantumCryptography.Contracts;
using DevOnBike.Heimdall.Randomization;
using Vectors = DevOnBike.Security.Tests.Pqc.HybridLegacyVectors;

namespace DevOnBike.Security.Tests.Pqc
{
    /// <summary>
    /// <see cref="PqcEnvelopedCryptoService"/> is open for extension (its key derivation and its key recovery are
    /// protected virtual) and takes any <see cref="IKeyDerivationFunction"/>. These tests pin what the binding of
    /// 11.2.0 means for both: which method makes the key of a new envelope, which one only reads earlier envelopes,
    /// and that the binding holds with every key derivation function of the library.
    /// </summary>
    public sealed class PqcEnvelopeExtensionTests
    {
        private static readonly byte[] Plaintext = Encoding.UTF8.GetBytes("payload of an extended envelope service");
        private static readonly byte[] Aad = "record-43"u8.ToArray();

        private static readonly Lazy<IAsymmetricKeyPair> EcKeys = new(() => new EcdhKeysGenerator().GenerateKeyPair());
        private static readonly Lazy<IAsymmetricKeyPair> MlKemKeys = new(() => new MlKemKeysGenerator().GenerateKeyPair());

        public static TheoryData<string> Kdfs => new("SP800-108", "HKDF-Microsoft", "HKDF-BouncyCastle");

        [Theory]
        [MemberData(nameof(Kdfs))]
        public void Envelope_Should_RoundTrip_AndRejectAReencodedEphemeralKey_ForEveryKdf(string kdf)
        {
            foreach (var acceptLegacy in new[] { true, false })
            {
                var service = Plain(Kdf(kdf), acceptLegacy);
                var good = service.Encrypt(Plaintext, Aad);

                var reencoded = EphemeralKeyEncodings.ReencodeEcKey(good.ClassicalEncapsulation, "Compressed");

                Assert.NotEqual(good.ClassicalEncapsulation, reencoded);
                Assert.Equal(Plaintext, service.Decrypt(good));
                Assert.Throws<AuthenticationTagMismatchException>(
                    () => service.Decrypt(With(good, classicalEncapsulation: reencoded)));
            }
        }

        [Fact]
        public void Envelope_Should_BeReadable_AcrossTheTwoHkdfImplementations()
        {
            var microsoft = Plain(Kdf("HKDF-Microsoft"), acceptLegacy: false);
            var bouncyCastle = Plain(Kdf("HKDF-BouncyCastle"), acceptLegacy: false);

            Assert.Equal(Plaintext, bouncyCastle.Decrypt(microsoft.Encrypt(Plaintext, Aad)));
            Assert.Equal(Plaintext, microsoft.Decrypt(bouncyCastle.Encrypt(Plaintext, Aad)));
        }

        [Fact]
        public void Envelope_Should_NotBeReadable_WithAnotherKdf()
        {
            var envelope = Plain(Kdf("SP800-108"), acceptLegacy: true).Encrypt(Plaintext, Aad);

            Assert.Throws<AuthenticationTagMismatchException>(() => Plain(Kdf("HKDF-Microsoft"), acceptLegacy: true).Decrypt(envelope));
        }

        /// <summary>
        /// The key of a new envelope comes from <c>DeriveKey(byte[], byte[])</c>. The one-argument overload is not
        /// called to write an envelope, nor to read one that the bound key opens.
        /// </summary>
        [Fact]
        public void NewEnvelope_Should_UseTheBoundDerivationOnly()
        {
            var service = new CountingService(EcKeys.Value, MlKemKeys.Value, acceptLegacy: true);

            var envelope = service.Encrypt(Plaintext, Aad);

            Assert.Equal((1, 0, 0), (service.BoundDerivations, service.LegacyDerivations, service.LegacyKeyRecoveries));

            Assert.Equal(Plaintext, service.Decrypt(envelope));

            Assert.Equal((2, 0, 0), (service.BoundDerivations, service.LegacyDerivations, service.LegacyKeyRecoveries));
        }

        /// <summary>An earlier envelope goes through the two legacy members, once each, after the bound key failed.</summary>
        [Fact]
        public void LegacyEnvelope_Should_UseTheLegacyMembers_OnlyWhenLegacyIsAccepted()
        {
            var accepting = new CountingService(LegacyEcKeys(), LegacyKemKeys(), acceptLegacy: true);

            Assert.Equal(B(Vectors.Plaintext), accepting.Decrypt(LegacyEnvelope()));
            Assert.Equal((1, 1, 1), (accepting.BoundDerivations, accepting.LegacyDerivations, accepting.LegacyKeyRecoveries));

            var strict = new CountingService(LegacyEcKeys(), LegacyKemKeys(), acceptLegacy: false);

            Assert.Throws<AuthenticationTagMismatchException>(() => strict.Decrypt(LegacyEnvelope()));
            Assert.Equal((1, 0, 0), (strict.BoundDerivations, strict.LegacyDerivations, strict.LegacyKeyRecoveries));
        }

        /// <summary>
        /// A subclass that mixes its own secret into the key must override both overloads. When it does, a service
        /// without that secret opens neither its new envelopes nor (here: there are none) its earlier ones.
        /// </summary>
        [Fact]
        public void SubclassWithItsOwnSecret_Should_KeepItInNewEnvelopes_WhenItOverridesBothOverloads()
        {
            var peppered = new PepperedService(EcKeys.Value, MlKemKeys.Value, "pepper-1"u8.ToArray());
            var envelope = peppered.Encrypt(Plaintext, Aad);

            Assert.Equal(Plaintext, peppered.Decrypt(envelope));

            Assert.Throws<AuthenticationTagMismatchException>(
                () => new PepperedService(EcKeys.Value, MlKemKeys.Value, "pepper-2"u8.ToArray()).Decrypt(envelope));
            Assert.Throws<AuthenticationTagMismatchException>(
                () => Plain(new Sp800108HmacCounterKeyDerivationFunction(), acceptLegacy: true).Decrypt(envelope));
        }

        // ------------------------------------------------------------------
        // helpers
        // ------------------------------------------------------------------

        private static IKeyDerivationFunction Kdf(string name)
        {
            return name switch
            {
                "SP800-108" => new Sp800108HmacCounterKeyDerivationFunction(),
                "HKDF-Microsoft" => new MicrosoftHkdfKeyDerivationFunction(),
                "HKDF-BouncyCastle" => new BouncyCastleHkdfKeyDerivationFunction(),
                _ => throw new ArgumentOutOfRangeException(nameof(name), name, null)
            };
        }

        private static PqcEnvelopedCryptoService Plain(IKeyDerivationFunction kdf, bool acceptLegacy)
        {
            return new PqcEnvelopedCryptoService(EcKeys.Value, MlKemKeys.Value, kdf, new MlKemEncapsulation(), new DefaultRandom(), acceptLegacy);
        }

        private static byte[] B(string base64)
        {
            return Convert.FromBase64String(base64);
        }

        private static IAsymmetricKeyPair LegacyEcKeys()
        {
            return AsymmetricKeyPair.Create(
                AsymmetricPublicKey.Create(Vectors.EcName, B(Vectors.EcPublic)),
                AsymmetricPrivateKey.Create(Vectors.EcName, B(Vectors.EcPrivate)));
        }

        private static IAsymmetricKeyPair LegacyKemKeys()
        {
            return AsymmetricKeyPair.Create(
                AsymmetricPublicKey.Create(Vectors.KemName, B(Vectors.KemPublic)),
                AsymmetricPrivateKey.Create(Vectors.KemName, B(Vectors.KemPrivate)));
        }

        private static PqcEnvelopedEncryptedData LegacyEnvelope()
        {
            return new PqcEnvelopedEncryptedData
            {
                Encapsulation = B(Vectors.EnvEncapsulation),
                ClassicalEncapsulation = B(Vectors.EnvClassical),
                WrappedDek = B(Vectors.EnvWrappedDek),
                KekNonce = B(Vectors.EnvKekNonce),
                KekTag = B(Vectors.EnvKekTag),
                DataNonce = B(Vectors.EnvDataNonce),
                DataTag = B(Vectors.EnvDataTag),
                Encrypted = B(Vectors.EnvEncrypted),
                Aad = B(Vectors.Aad)
            };
        }

        private static PqcEnvelopedEncryptedData With(PqcEnvelopedEncryptedData source, byte[] classicalEncapsulation)
        {
            return new PqcEnvelopedEncryptedData
            {
                Encapsulation = source.Encapsulation,
                ClassicalEncapsulation = classicalEncapsulation,
                WrappedDek = source.WrappedDek,
                KekNonce = source.KekNonce,
                KekTag = source.KekTag,
                DataNonce = source.DataNonce,
                DataTag = source.DataTag,
                Encrypted = source.Encrypted,
                Aad = source.Aad
            };
        }

#pragma warning disable CS0672, CS0618 // the tests override and call the overload that only reads earlier envelopes

        private sealed class CountingService(IAsymmetricKeyPair classical, IAsymmetricKeyPair kem, bool acceptLegacy)
            : PqcEnvelopedCryptoService(classical, kem, new Sp800108HmacCounterKeyDerivationFunction(), new MlKemEncapsulation(), new DefaultRandom(), acceptLegacy)
        {
            public int BoundDerivations { get; private set; }
            public int LegacyDerivations { get; private set; }
            public int LegacyKeyRecoveries { get; private set; }

            protected override byte[] DeriveKey(byte[] data, byte[] context)
            {
                BoundDerivations++;

                return base.DeriveKey(data, context);
            }

            protected override byte[] DeriveKey(byte[] data)
            {
                LegacyDerivations++;

                return base.DeriveKey(data);
            }

            protected override byte[] CreateLegacyKeyWrappingKeyForDecryption(byte[] pqcEncapsulation, byte[] classicalEncapsulation)
            {
                LegacyKeyRecoveries++;

                return base.CreateLegacyKeyWrappingKeyForDecryption(pqcEncapsulation, classicalEncapsulation);
            }
        }

        private sealed class PepperedService(IAsymmetricKeyPair classical, IAsymmetricKeyPair kem, byte[] pepper)
            : PqcEnvelopedCryptoService(classical, kem, new Sp800108HmacCounterKeyDerivationFunction(), new MlKemEncapsulation(), new DefaultRandom())
        {
            protected override byte[] DeriveKey(byte[] data, byte[] context)
            {
                return base.DeriveKey([.. data, .. pepper], context);
            }

            protected override byte[] DeriveKey(byte[] data)
            {
                return base.DeriveKey([.. data, .. pepper]);
            }
        }

#pragma warning restore CS0672, CS0618
    }
}
