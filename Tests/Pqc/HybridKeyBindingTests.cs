using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using DevOnBike.Heimdall.Cryptography;
using DevOnBike.Heimdall.Cryptography.Abstractions;
using DevOnBike.Heimdall.Cryptography.Contracts;
using DevOnBike.Heimdall.PostQuantumCryptography;
using DevOnBike.Heimdall.PostQuantumCryptography.Abstractions;
using DevOnBike.Heimdall.PostQuantumCryptography.Contracts;
using DevOnBike.Heimdall.Randomization;
using static DevOnBike.Security.Tests.Pqc.EphemeralKeyEncodings;
using Vectors = DevOnBike.Security.Tests.Pqc.HybridLegacyVectors;

namespace DevOnBike.Security.Tests.Pqc
{
    /// <summary>
    /// The key of the two hybrid schemes (<see cref="HybridEncryptor"/> / <see cref="HybridDecryptor"/> and
    /// <see cref="PqcEnvelopedCryptoService"/>) is bound to both encapsulations of the ciphertext. These tests pin:
    /// <list type="bullet">
    /// <item>ciphertexts written before the binding (<see cref="HybridLegacyVectors"/>) are still read by default
    /// and refused when <c>acceptLegacyKeyDerivation</c> is <c>false</c>;</item>
    /// <item>a new ciphertext whose ephemeral key was re-encoded, negated or bit-flipped is refused in EVERY mode -
    /// the second attempt with the earlier derivation must not be a way around the binding;</item>
    /// <item>the layout of <see cref="HybridKeyAgreement.BindingInfo"/> and of the two derivations, computed here
    /// by hand from the documented layout.</item>
    /// </list>
    /// </summary>
    public sealed class HybridKeyBindingTests
    {
        private const string Default = "Default";
        private const string AcceptLegacy = "AcceptLegacy";
        private const string Strict = "Strict";

        private const string Ec = "EC";
        private const string X25519 = "X25519";

        private const int TagSize = 16;

        private static readonly byte[] Plaintext = Encoding.UTF8.GetBytes("payload under a key that is bound to its encapsulations");
        private static readonly byte[] Aad = "record-42"u8.ToArray();

        private static readonly Lazy<IAsymmetricKeyPair> EcKeys = new(() => new EcdhKeysGenerator().GenerateKeyPair());
        private static readonly Lazy<IAsymmetricKeyPair> X25519Keys = new(() => new X25519KeysGenerator().GenerateKeyPair());
        private static readonly Lazy<IAsymmetricKeyPair> MlKemKeys = new(() => new MlKemKeysGenerator().GenerateKeyPair());

        /// <summary>The three ways to build a recipient: the old constructor, and the new one with each value.</summary>
        private static readonly string[] Modes = [Default, AcceptLegacy, Strict];

        public static TheoryData<string> AllModes => new(Modes);

        public static TheoryData<string> LegacyAcceptingModes => new(Default, AcceptLegacy);

        public static TheoryData<string, string> SchemesAndModes()
        {
            var data = new TheoryData<string, string>();

            foreach (var scheme in new[] { Ec, X25519 })
            {
                foreach (var mode in Modes)
                {
                    data.Add(scheme, mode);
                }
            }

            return data;
        }

        public static TheoryData<string, string> SchemesAndLegacyAcceptingModes => new()
        {
            { Ec, Default }, { Ec, AcceptLegacy }, { X25519, Default }, { X25519, AcceptLegacy }
        };

        public static TheoryData<string, string> EcEncodingsAndModes()
        {
            var data = new TheoryData<string, string>();

            foreach (var encoding in EcEncodings)
            {
                foreach (var mode in Modes)
                {
                    data.Add(encoding, mode);
                }
            }

            return data;
        }

        public static TheoryData<string, string> X25519EncodingsAndModes()
        {
            var data = new TheoryData<string, string>();

            foreach (var encoding in X25519Encodings)
            {
                foreach (var mode in Modes)
                {
                    data.Add(encoding, mode);
                }
            }

            return data;
        }

        public static TheoryData<string> EcEncodingNames => new(EcEncodings);

        public static TheoryData<string> Schemes => new(Ec, X25519);

        // ------------------------------------------------------------------
        // a. ciphertexts written before the key was bound
        // ------------------------------------------------------------------

        [Fact]
        public void LegacyVectors_Should_HoldTheExpectedMessage()
        {
            // guards the fixture: the comparisons below are against this text, not against an empty array
            Assert.Equal("legacy hybrid payload, made before 11.2.0", Encoding.UTF8.GetString(B(Vectors.Plaintext)));
            Assert.Equal("record-7", Encoding.UTF8.GetString(B(Vectors.Aad)));
        }

        [Theory]
        [MemberData(nameof(SchemesAndLegacyAcceptingModes))]
        public void HybridDecryptor_Should_Decrypt_ALegacyCiphertext(string scheme, string mode)
        {
            using var classical = LegacyClassicalPrivateKey(scheme);
            using var kem = LegacyKemPrivateKey();

            Assert.Equal(B(Vectors.Plaintext), Decryptor(mode).Decrypt(LegacyCiphertext(scheme), classical, kem));
        }

        [Theory]
        [MemberData(nameof(Schemes))]
        public void HybridDecryptor_Should_Reject_ALegacyCiphertext_WhenLegacyDerivationIsRefused(string scheme)
        {
            using var classical = LegacyClassicalPrivateKey(scheme);
            using var kem = LegacyKemPrivateKey();

            Assert.Throws<AuthenticationTagMismatchException>(
                () => Decryptor(Strict).Decrypt(LegacyCiphertext(scheme), classical, kem));
        }

        [Theory]
        [MemberData(nameof(SchemesAndLegacyAcceptingModes))]
        public void HybridDecryptor_Should_Reject_ALegacyCiphertextWithOneFlippedPayloadByte(string scheme, string mode)
        {
            using var classical = LegacyClassicalPrivateKey(scheme);
            using var kem = LegacyKemPrivateKey();

            var good = LegacyCiphertext(scheme);
            var decryptor = Decryptor(mode);

            // every byte of the payload and of its tag
            for (var i = 0; i < good.Ciphertext.Length; i++)
            {
                var damaged = With(good, ciphertext: FlipByte(good.Ciphertext, i));

                Assert.Throws<AuthenticationTagMismatchException>(() => decryptor.Decrypt(damaged, classical, kem));
            }

            Assert.Throws<AuthenticationTagMismatchException>(
                () => decryptor.Decrypt(With(good, nonce: FlipByte(good.Nonce, 0)), classical, kem));
        }

        /// <summary>
        /// Records current behaviour, and the reason for the strict mode: a ciphertext of an earlier version is
        /// under a key that is not bound, so while such ciphertexts are accepted, a re-encoded ephemeral key in
        /// one of THEM still decrypts. Only <c>acceptLegacyKeyDerivation: false</c> closes that.
        /// </summary>
        [Theory]
        [MemberData(nameof(EcEncodingNames))]
        public void HybridDecryptor_Should_Decrypt_ALegacyCiphertextWithReencodedEphemeralKey_UnlessLegacyDerivationIsRefused(string encoding)
        {
            using var classical = LegacyClassicalPrivateKey(Ec);
            using var kem = LegacyKemPrivateKey();

            var good = LegacyCiphertext(Ec);
            var modified = With(good, classicalEncapsulation: ReencodeEcKey(good.ClassicalEncapsulation, encoding));

            Assert.NotEqual(good.ClassicalEncapsulation, modified.ClassicalEncapsulation);
            Assert.Equal(B(Vectors.Plaintext), Decryptor(Default).Decrypt(modified, classical, kem));
            Assert.Throws<AuthenticationTagMismatchException>(() => Decryptor(Strict).Decrypt(modified, classical, kem));
        }

        [Theory]
        [MemberData(nameof(LegacyAcceptingModes))]
        public void PqcEnvelopedCryptoService_Should_Decrypt_ALegacyEnvelope(string mode)
        {
            Assert.Equal(B(Vectors.Plaintext), Service(LegacyEcKeys(), LegacyKemKeys(), mode).Decrypt(LegacyEnvelope()));
        }

        [Fact]
        public void PqcEnvelopedCryptoService_Should_Reject_ALegacyEnvelope_WhenLegacyDerivationIsRefused()
        {
            var service = Service(LegacyEcKeys(), LegacyKemKeys(), Strict);

            Assert.Throws<AuthenticationTagMismatchException>(() => service.Decrypt(LegacyEnvelope()));
        }

        /// <summary>
        /// Records current behaviour: the same limitation as for <see cref="HybridDecryptor"/> - an envelope of an
        /// earlier version stays malleable until <c>acceptLegacyKeyDerivation</c> is <c>false</c>.
        /// </summary>
        [Theory]
        [MemberData(nameof(EcEncodingNames))]
        public void PqcEnvelopedCryptoService_Should_Decrypt_ALegacyEnvelopeWithReencodedEphemeralKey_UnlessLegacyDerivationIsRefused(string encoding)
        {
            var good = LegacyEnvelope();
            var reencoded = ReencodeEcKey(good.ClassicalEncapsulation, encoding);
            var modified = WithField(good, nameof(PqcEnvelopedEncryptedData.ClassicalEncapsulation), reencoded);

            Assert.NotEqual(good.ClassicalEncapsulation, reencoded);
            Assert.Equal(B(Vectors.Plaintext), Service(LegacyEcKeys(), LegacyKemKeys(), Default).Decrypt(modified));
            Assert.Throws<AuthenticationTagMismatchException>(
                () => Service(LegacyEcKeys(), LegacyKemKeys(), Strict).Decrypt(modified));
        }

        [Theory]
        [InlineData(nameof(PqcEnvelopedEncryptedData.Encapsulation))]
        [InlineData(nameof(PqcEnvelopedEncryptedData.WrappedDek))]
        [InlineData(nameof(PqcEnvelopedEncryptedData.KekNonce))]
        [InlineData(nameof(PqcEnvelopedEncryptedData.KekTag))]
        [InlineData(nameof(PqcEnvelopedEncryptedData.DataNonce))]
        [InlineData(nameof(PqcEnvelopedEncryptedData.DataTag))]
        [InlineData(nameof(PqcEnvelopedEncryptedData.Encrypted))]
        [InlineData(nameof(PqcEnvelopedEncryptedData.Aad))]
        public void PqcEnvelopedCryptoService_Should_Reject_ALegacyEnvelopeWithOneFlippedByte(string field)
        {
            var good = LegacyEnvelope();
            var original = GetField(good, field);

            foreach (var mode in new[] { Default, AcceptLegacy })
            {
                var service = Service(LegacyEcKeys(), LegacyKemKeys(), mode);

                foreach (var index in new[] { 0, original.Length / 2, original.Length - 1 })
                {
                    var damaged = WithField(good, field, FlipByte(original, index));

                    Assert.Throws<AuthenticationTagMismatchException>(() => service.Decrypt(damaged));
                }
            }
        }

        // ------------------------------------------------------------------
        // b. new ciphertexts: the key is bound, in every mode
        // ------------------------------------------------------------------

        [Theory]
        [MemberData(nameof(SchemesAndModes))]
        public void HybridDecryptor_Should_Decrypt_AFreshCiphertext(string scheme, string mode)
        {
            var classical = ClassicalKeys(scheme);
            var ciphertext = new HybridEncryptor().Encrypt(Plaintext, classical.Public, MlKemKeys.Value.Public);

            Assert.Equal(Plaintext, Decryptor(mode).Decrypt(ciphertext, classical.Private, MlKemKeys.Value.Private));
        }

        [Theory]
        [MemberData(nameof(EcEncodingsAndModes))]
        public void HybridDecryptor_Should_Reject_AReencodedEcEphemeralKey(string encoding, string mode)
        {
            var keys = EcKeys.Value;
            var good = new HybridEncryptor().Encrypt(Plaintext, keys.Public, MlKemKeys.Value.Public);
            var reencoded = ReencodeEcKey(good.ClassicalEncapsulation, encoding);

            // the attack is real: other bytes, the same shared secret
            Assert.NotEqual(good.ClassicalEncapsulation, reencoded);
            Assert.Equal(
                HybridKeyAgreement.Agree(keys.Private.Content, good.ClassicalEncapsulation),
                HybridKeyAgreement.Agree(keys.Private.Content, reencoded));

            var modified = With(good, classicalEncapsulation: reencoded);

            Assert.Throws<AuthenticationTagMismatchException>(
                () => Decryptor(mode).Decrypt(modified, keys.Private, MlKemKeys.Value.Private));
        }

        /// <summary>
        /// X25519 has its own spellings of one key: the top bit of the u coordinate is ignored, and Bouncy Castle
        /// reads the key with a NULL parameter and in the indefinite-length form as well.
        /// </summary>
        [Theory]
        [MemberData(nameof(X25519EncodingsAndModes))]
        public void HybridDecryptor_Should_Reject_AReencodedX25519EphemeralKey(string encoding, string mode)
        {
            var keys = X25519Keys.Value;
            var good = new HybridEncryptor().Encrypt(Plaintext, keys.Public, MlKemKeys.Value.Public);
            var reencoded = ReencodeX25519Key(good.ClassicalEncapsulation, encoding);

            Assert.NotEqual(good.ClassicalEncapsulation, reencoded);
            Assert.Equal(
                HybridKeyAgreement.Agree(keys.Private.Content, good.ClassicalEncapsulation),
                HybridKeyAgreement.Agree(keys.Private.Content, reencoded));

            var modified = With(good, classicalEncapsulation: reencoded);

            Assert.Throws<AuthenticationTagMismatchException>(
                () => Decryptor(mode).Decrypt(modified, keys.Private, MlKemKeys.Value.Private));
        }

        [Theory]
        [MemberData(nameof(SchemesAndModes))]
        public void HybridDecryptor_Should_Reject_AnEncapsulationOfAnotherCiphertext(string scheme, string mode)
        {
            var classical = ClassicalKeys(scheme);
            var encryptor = new HybridEncryptor();
            var decryptor = Decryptor(mode);

            // two ciphertexts of the same message for the same keys
            var first = encryptor.Encrypt(Plaintext, classical.Public, MlKemKeys.Value.Public);
            var second = encryptor.Encrypt(Plaintext, classical.Public, MlKemKeys.Value.Public);

            Assert.Equal(Plaintext, decryptor.Decrypt(first, classical.Private, MlKemKeys.Value.Private));
            Assert.Equal(Plaintext, decryptor.Decrypt(second, classical.Private, MlKemKeys.Value.Private));

            Assert.Throws<AuthenticationTagMismatchException>(() => decryptor.Decrypt(
                With(first, pqcEncapsulation: second.PqcEncapsulation), classical.Private, MlKemKeys.Value.Private));
            Assert.Throws<AuthenticationTagMismatchException>(() => decryptor.Decrypt(
                With(first, classicalEncapsulation: second.ClassicalEncapsulation), classical.Private, MlKemKeys.Value.Private));
        }

        [Theory]
        [MemberData(nameof(AllModes))]
        public void PqcEnvelopedCryptoService_Should_Decrypt_AFreshEnvelope(string mode)
        {
            var sender = Service(EcKeys.Value, MlKemKeys.Value, Default);
            var enveloped = sender.Encrypt(Plaintext, Aad);

            Assert.Equal(Plaintext, Service(EcKeys.Value, MlKemKeys.Value, mode).Decrypt(enveloped));
        }

        [Theory]
        [MemberData(nameof(EcEncodingsAndModes))]
        public void PqcEnvelopedCryptoService_Should_Reject_AReencodedEphemeralKey(string encoding, string mode)
        {
            var service = Service(EcKeys.Value, MlKemKeys.Value, mode);
            var good = service.Encrypt(Plaintext, Aad);
            var reencoded = ReencodeEcKey(good.ClassicalEncapsulation, encoding);

            Assert.NotEqual(good.ClassicalEncapsulation, reencoded);
            Assert.Equal(
                HybridKeyAgreement.Agree(EcKeys.Value.Private.Content, good.ClassicalEncapsulation),
                HybridKeyAgreement.Agree(EcKeys.Value.Private.Content, reencoded));

            var modified = WithField(good, nameof(PqcEnvelopedEncryptedData.ClassicalEncapsulation), reencoded);

            Assert.Equal(Plaintext, service.Decrypt(good));
            Assert.Throws<AuthenticationTagMismatchException>(() => service.Decrypt(modified));
        }

        [Theory]
        [MemberData(nameof(AllModes))]
        public void PqcEnvelopedCryptoService_Should_Reject_AnEncapsulationOfAnotherEnvelope(string mode)
        {
            var service = Service(EcKeys.Value, MlKemKeys.Value, mode);
            var first = service.Encrypt(Plaintext, Aad);
            var second = service.Encrypt(Plaintext, Aad);

            Assert.Equal(Plaintext, service.Decrypt(first));
            Assert.Equal(Plaintext, service.Decrypt(second));

            Assert.Throws<AuthenticationTagMismatchException>(() => service.Decrypt(
                WithField(first, nameof(PqcEnvelopedEncryptedData.Encapsulation), second.Encapsulation)));
            Assert.Throws<AuthenticationTagMismatchException>(() => service.Decrypt(
                WithField(first, nameof(PqcEnvelopedEncryptedData.ClassicalEncapsulation), second.ClassicalEncapsulation)));
        }

        // ------------------------------------------------------------------
        // c. HybridKeyAgreement.BindingInfo
        // ------------------------------------------------------------------

        [Fact]
        public void BindingInfo_Should_ReturnLabelFollowedBy32Bytes()
        {
            var label = "some label"u8.ToArray();
            var info = HybridKeyAgreement.BindingInfo(label, [1, 2, 3], [4, 5]);

            Assert.Equal(label.Length + 32, info.Length);
            Assert.Equal(label, info[..label.Length]);

            // the label is a prefix only: it does not go into the hash
            var withoutLabel = HybridKeyAgreement.BindingInfo([], [1, 2, 3], [4, 5]);

            Assert.Equal(32, withoutLabel.Length);
            Assert.Equal(withoutLabel, info[label.Length..]);
        }

        [Fact]
        public void BindingInfo_Should_MatchTheDocumentedLayout_ForAKnownAnswer()
        {
            var label = "label"u8.ToArray();
            var classical = "classical"u8.ToArray();
            var pqc = "post-quantum"u8.ToArray();

            // SHA-256(00000009 "classical" 0000000C "post-quantum"), computed outside .NET (printf | sha256sum)
            const string knownAnswer = "F20931EE11AAD6F8D62A7F7889B327468D09194DB771F631F9318F0EFE44B185";

            var info = HybridKeyAgreement.BindingInfo(label, classical, pqc);

            Assert.Equal(Convert.ToHexString(label) + knownAnswer, Convert.ToHexString(info));
            Assert.Equal(Concat(label, SHA256.HashData(Layout(classical, pqc))), info);
        }

        [Fact]
        public void BindingInfo_Should_MatchTheDocumentedLayout_ForRealEncapsulations()
        {
            var ciphertext = new HybridEncryptor().Encrypt(Plaintext, EcKeys.Value.Public, MlKemKeys.Value.Public);
            var label = HybridEncryptor.KdfLabel;

            Assert.Equal(
                Concat(label, SHA256.HashData(Layout(ciphertext.ClassicalEncapsulation, ciphertext.PqcEncapsulation))),
                HybridKeyAgreement.BindingInfo(label, ciphertext.ClassicalEncapsulation, ciphertext.PqcEncapsulation));
        }

        [Fact]
        public void BindingInfo_Should_Change_ForOneChangedByteOfEitherEncapsulation()
        {
            var ciphertext = new HybridEncryptor().Encrypt(Plaintext, EcKeys.Value.Public, MlKemKeys.Value.Public);
            var classical = ciphertext.ClassicalEncapsulation;
            var pqc = ciphertext.PqcEncapsulation;
            var label = HybridEncryptor.KdfLabel;
            var original = HybridKeyAgreement.BindingInfo(label, classical, pqc);

            for (var i = 0; i < classical.Length; i++)
            {
                Assert.NotEqual(original, HybridKeyAgreement.BindingInfo(label, FlipByte(classical, i), pqc));
            }

            for (var i = 0; i < pqc.Length; i++)
            {
                Assert.NotEqual(original, HybridKeyAgreement.BindingInfo(label, classical, FlipByte(pqc, i)));
            }

            // the same inputs give the same output: the differences above are not noise
            Assert.Equal(original, HybridKeyAgreement.BindingInfo(label, (byte[])classical.Clone(), (byte[])pqc.Clone()));
        }

        [Fact]
        public void BindingInfo_Should_Change_ForAByteMovedFromTheFirstInputToTheSecond()
        {
            var label = HybridEncryptor.KdfLabel;

            // both pairs concatenate to the same six bytes; only the length prefixes tell them apart
            var whole = HybridKeyAgreement.BindingInfo(label, [1, 2, 3], [4, 5, 6]);
            var moved = HybridKeyAgreement.BindingInfo(label, [1, 2], [3, 4, 5, 6]);

            Assert.NotEqual(whole, moved);

            // the same at the two ends: everything in the first input, everything in the second
            Assert.NotEqual(
                HybridKeyAgreement.BindingInfo(label, [1, 2, 3, 4, 5, 6], []),
                HybridKeyAgreement.BindingInfo(label, [], [1, 2, 3, 4, 5, 6]));
            Assert.NotEqual(whole, HybridKeyAgreement.BindingInfo(label, [1, 2, 3, 4, 5, 6], []));
        }

        [Fact]
        public void BindingInfo_Should_Change_ForSwappedInputs()
        {
            var label = HybridEncryptor.KdfLabel;

            Assert.NotEqual(
                HybridKeyAgreement.BindingInfo(label, [1, 2, 3], [4, 5, 6]),
                HybridKeyAgreement.BindingInfo(label, [4, 5, 6], [1, 2, 3]));
        }

        [Fact]
        public void BindingInfo_Should_ThrowArgumentNullException_ForNullEncapsulation()
        {
            Assert.Throws<ArgumentNullException>(() => HybridKeyAgreement.BindingInfo(HybridEncryptor.KdfLabel, null, [1]));
            Assert.Throws<ArgumentNullException>(() => HybridKeyAgreement.BindingInfo(HybridEncryptor.KdfLabel, [1], null));
        }

        // ------------------------------------------------------------------
        // c/d. the two derivations, by hand
        // ------------------------------------------------------------------

        /// <summary>
        /// The format of 11.2.0, from first principles: HKDF-SHA256 over Z_classical || Z_pqc with
        /// info = "DevOnBike.Heimdall.HybridEncryption.v2" || SHA-256(len || classical || len || pqc).
        /// </summary>
        [Theory]
        [MemberData(nameof(Schemes))]
        public void HybridEncryptor_Should_EncryptUnderTheKeyBoundToBothEncapsulations(string scheme)
        {
            var classical = ClassicalKeys(scheme);
            var ciphertext = new HybridEncryptor().Encrypt(Plaintext, classical.Public, MlKemKeys.Value.Public);
            var (classicalSecret, pqcSecret) = Secrets(ciphertext, classical.Private, MlKemKeys.Value.Private);

            var info = Concat(
                "DevOnBike.Heimdall.HybridEncryption.v2"u8.ToArray(),
                SHA256.HashData(Layout(ciphertext.ClassicalEncapsulation, ciphertext.PqcEncapsulation)));
            var key = HKDF.DeriveKey(HashAlgorithmName.SHA256, Concat(classicalSecret, pqcSecret), 32, salt: null, info: info);

            Assert.Equal(Plaintext, OpenByHand(ciphertext, key));

            // and the library's own derivation is that one
            var derived = new byte[32];

            HybridEncryptor.DeriveKey(classicalSecret, pqcSecret, ciphertext.ClassicalEncapsulation, ciphertext.PqcEncapsulation, derived);

            Assert.Equal(key, derived);
        }

        [Theory]
        [MemberData(nameof(Schemes))]
        public void HybridEncryptor_Should_NotProduceACiphertextReadableWithTheLegacyDerivation(string scheme)
        {
            var classical = ClassicalKeys(scheme);
            var ciphertext = new HybridEncryptor().Encrypt(Plaintext, classical.Public, MlKemKeys.Value.Public);
            var (classicalSecret, pqcSecret) = Secrets(ciphertext, classical.Private, MlKemKeys.Value.Private);

            var legacyKey = new byte[32];

            HybridEncryptor.DeriveLegacyKey(classicalSecret, pqcSecret, legacyKey);

            Assert.Throws<AuthenticationTagMismatchException>(() => OpenByHand(ciphertext, legacyKey));
        }

        /// <summary>
        /// The control for the test above: the same steps by hand DO open a ciphertext of an earlier version, so a
        /// failure there is about the key and not about the steps. Also pins the earlier derivation:
        /// HKDF-SHA256 with info = "DevOnBike.Heimdall.HybridEncryption.v1".
        /// </summary>
        [Theory]
        [MemberData(nameof(Schemes))]
        public void DeriveLegacyKey_Should_OpenALegacyCiphertext(string scheme)
        {
            using var classical = LegacyClassicalPrivateKey(scheme);
            using var kem = LegacyKemPrivateKey();

            var ciphertext = LegacyCiphertext(scheme);
            var (classicalSecret, pqcSecret) = Secrets(ciphertext, classical, kem);

            var legacyKey = new byte[32];

            HybridEncryptor.DeriveLegacyKey(classicalSecret, pqcSecret, legacyKey);

            Assert.Equal(B(Vectors.Plaintext), OpenByHand(ciphertext, legacyKey));
            Assert.Equal(
                HKDF.DeriveKey(HashAlgorithmName.SHA256, Concat(classicalSecret, pqcSecret), 32, salt: null,
                    info: "DevOnBike.Heimdall.HybridEncryption.v1"u8.ToArray()),
                legacyKey);

            // the bound key does not open it: this vector really is of the earlier format
            var boundKey = new byte[32];

            HybridEncryptor.DeriveKey(classicalSecret, pqcSecret, ciphertext.ClassicalEncapsulation, ciphertext.PqcEncapsulation, boundKey);

            Assert.Throws<AuthenticationTagMismatchException>(() => OpenByHand(ciphertext, boundKey));
        }

        /// <summary>
        /// The envelope of 11.2.0, from first principles: the key wrapping key is
        /// KDF(Z_classical || Z_pqc, label "HybridKey", context "HybridContext.v2" || SHA-256(len || classical || len || pqc)).
        /// </summary>
        [Fact]
        public void PqcEnvelopedCryptoService_Should_WrapTheDekUnderTheKeyBoundToBothEncapsulations()
        {
            var enveloped = Service(EcKeys.Value, MlKemKeys.Value, Default).Encrypt(Plaintext, Aad);

            var context = Concat(
                "HybridContext.v2"u8.ToArray(),
                SHA256.HashData(Layout(enveloped.ClassicalEncapsulation, enveloped.Encapsulation)));
            var kek = EnvelopeKek(enveloped, EcKeys.Value.Private, MlKemKeys.Value.Private, context);

            Assert.Equal(Plaintext, OpenEnvelopeByHand(enveloped, kek));
        }

        [Fact]
        public void PqcEnvelopedCryptoService_Should_NotProduceAnEnvelopeReadableWithTheLegacyDerivation()
        {
            var enveloped = Service(EcKeys.Value, MlKemKeys.Value, Default).Encrypt(Plaintext, Aad);
            var legacyKek = EnvelopeKek(enveloped, EcKeys.Value.Private, MlKemKeys.Value.Private, "HybridContext"u8.ToArray());

            Assert.Throws<AuthenticationTagMismatchException>(() => OpenEnvelopeByHand(enveloped, legacyKek));
        }

        /// <summary>The control for the test above, and the pin of the earlier derivation (context "HybridContext").</summary>
        [Fact]
        public void LegacyKeyWrappingKey_Should_OpenALegacyEnvelope()
        {
            var enveloped = LegacyEnvelope();
            var ecKeys = LegacyEcKeys();
            var kemKeys = LegacyKemKeys();

            var legacyKek = EnvelopeKek(enveloped, ecKeys.Private, kemKeys.Private, "HybridContext"u8.ToArray());

            Assert.Equal(B(Vectors.Plaintext), OpenEnvelopeByHand(enveloped, legacyKek));

            var boundKek = EnvelopeKek(enveloped, ecKeys.Private, kemKeys.Private, Concat(
                "HybridContext.v2"u8.ToArray(),
                SHA256.HashData(Layout(enveloped.ClassicalEncapsulation, enveloped.Encapsulation))));

            Assert.Throws<AuthenticationTagMismatchException>(() => OpenEnvelopeByHand(enveloped, boundKek));
        }

        // ------------------------------------------------------------------
        // helpers
        // ------------------------------------------------------------------

        private static byte[] B(string base64)
        {
            return Convert.FromBase64String(base64);
        }

        private static IAsymmetricKeyPair ClassicalKeys(string scheme)
        {
            return scheme switch
            {
                Ec => EcKeys.Value,
                X25519 => X25519Keys.Value,
                _ => throw new ArgumentOutOfRangeException(nameof(scheme), scheme, null)
            };
        }

        private static HybridDecryptor Decryptor(string mode)
        {
            return mode switch
            {
                Default => new HybridDecryptor(),
                AcceptLegacy => new HybridDecryptor(new MlKemEncapsulation(), acceptLegacyKeyDerivation: true),
                Strict => new HybridDecryptor(new MlKemEncapsulation(), acceptLegacyKeyDerivation: false),
                _ => throw new ArgumentOutOfRangeException(nameof(mode), mode, null)
            };
        }

        private static PqcEnvelopedCryptoService Service(IAsymmetricKeyPair classical, IAsymmetricKeyPair kem, string mode)
        {
            var kdf = new Sp800108HmacCounterKeyDerivationFunction();
            var encapsulation = new MlKemEncapsulation();
            var random = new DefaultRandom();

            return mode switch
            {
                Default => new PqcEnvelopedCryptoService(classical, kem, kdf, encapsulation, random),
                AcceptLegacy => new PqcEnvelopedCryptoService(classical, kem, kdf, encapsulation, random, acceptLegacyKeyDerivation: true),
                Strict => new PqcEnvelopedCryptoService(classical, kem, kdf, encapsulation, random, acceptLegacyKeyDerivation: false),
                _ => throw new ArgumentOutOfRangeException(nameof(mode), mode, null)
            };
        }

        // the keys of the vectors are rebuilt for every use: Dispose of a private key wipes its array

        private static AsymmetricPrivateKey LegacyClassicalPrivateKey(string scheme)
        {
            return scheme switch
            {
                Ec => AsymmetricPrivateKey.Create(Vectors.EcName, B(Vectors.EcPrivate)),
                X25519 => AsymmetricPrivateKey.Create(Vectors.XName, B(Vectors.XPrivate)),
                _ => throw new ArgumentOutOfRangeException(nameof(scheme), scheme, null)
            };
        }

        private static AsymmetricPrivateKey LegacyKemPrivateKey()
        {
            return AsymmetricPrivateKey.Create(Vectors.KemName, B(Vectors.KemPrivate));
        }

        private static AsymmetricKeyPair LegacyEcKeys()
        {
            return AsymmetricKeyPair.Create(
                AsymmetricPublicKey.Create(Vectors.EcName, B(Vectors.EcPublic)),
                LegacyClassicalPrivateKey(Ec));
        }

        private static AsymmetricKeyPair LegacyKemKeys()
        {
            return AsymmetricKeyPair.Create(
                AsymmetricPublicKey.Create(Vectors.KemName, B(Vectors.KemPublic)),
                LegacyKemPrivateKey());
        }

        private static HybridCiphertext LegacyCiphertext(string scheme)
        {
            return scheme switch
            {
                Ec => new HybridCiphertext
                {
                    ClassicalEncapsulation = B(Vectors.EcClassical),
                    PqcEncapsulation = B(Vectors.EcPqc),
                    Ciphertext = B(Vectors.EcCiphertext),
                    Nonce = B(Vectors.EcNonce),
                },
                X25519 => new HybridCiphertext
                {
                    ClassicalEncapsulation = B(Vectors.XClassical),
                    PqcEncapsulation = B(Vectors.XPqc),
                    Ciphertext = B(Vectors.XCiphertext),
                    Nonce = B(Vectors.XNonce),
                },
                _ => throw new ArgumentOutOfRangeException(nameof(scheme), scheme, null)
            };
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
                Aad = B(Vectors.Aad),
            };
        }

        private static HybridCiphertext With(
            IHybridCiphertext source,
            byte[] classicalEncapsulation = null,
            byte[] pqcEncapsulation = null,
            byte[] ciphertext = null,
            byte[] nonce = null)
        {
            return new HybridCiphertext
            {
                ClassicalEncapsulation = classicalEncapsulation ?? source.ClassicalEncapsulation,
                PqcEncapsulation = pqcEncapsulation ?? source.PqcEncapsulation,
                Ciphertext = ciphertext ?? source.Ciphertext,
                Nonce = nonce ?? source.Nonce,
            };
        }

        private static byte[] GetField(PqcEnvelopedEncryptedData data, string field)
        {
            return (byte[])typeof(PqcEnvelopedEncryptedData).GetProperty(field)!.GetValue(data);
        }

        private static PqcEnvelopedEncryptedData WithField(PqcEnvelopedEncryptedData data, string field, byte[] value)
        {
            byte[] Pick(string name, byte[] current)
            {
                return name == field ? value : current;
            }

            Assert.NotNull(typeof(PqcEnvelopedEncryptedData).GetProperty(field));

            return new PqcEnvelopedEncryptedData
            {
                Encapsulation = Pick(nameof(PqcEnvelopedEncryptedData.Encapsulation), data.Encapsulation),
                ClassicalEncapsulation = Pick(nameof(PqcEnvelopedEncryptedData.ClassicalEncapsulation), data.ClassicalEncapsulation),
                WrappedDek = Pick(nameof(PqcEnvelopedEncryptedData.WrappedDek), data.WrappedDek),
                KekNonce = Pick(nameof(PqcEnvelopedEncryptedData.KekNonce), data.KekNonce),
                KekTag = Pick(nameof(PqcEnvelopedEncryptedData.KekTag), data.KekTag),
                DataNonce = Pick(nameof(PqcEnvelopedEncryptedData.DataNonce), data.DataNonce),
                DataTag = Pick(nameof(PqcEnvelopedEncryptedData.DataTag), data.DataTag),
                Encrypted = Pick(nameof(PqcEnvelopedEncryptedData.Encrypted), data.Encrypted),
                Aad = Pick(nameof(PqcEnvelopedEncryptedData.Aad), data.Aad),
            };
        }

        private static byte[] FlipByte(byte[] source, int index)
        {
            var bytes = (byte[])source.Clone();

            bytes[index] ^= 0x01;

            return bytes;
        }

        private static byte[] Concat(byte[] first, byte[] second)
        {
            var bytes = new byte[first.Length + second.Length];

            first.CopyTo(bytes, 0);
            second.CopyTo(bytes, first.Length);

            return bytes;
        }

        /// <summary>
        /// The documented input of the binding hash: 4-byte big-endian length, bytes, 4-byte big-endian length, bytes.
        /// </summary>
        private static byte[] Layout(byte[] classicalEncapsulation, byte[] pqcEncapsulation)
        {
            var bytes = new byte[4 + classicalEncapsulation.Length + 4 + pqcEncapsulation.Length];

            BinaryPrimitives.WriteUInt32BigEndian(bytes, (uint)classicalEncapsulation.Length);
            classicalEncapsulation.CopyTo(bytes, 4);
            BinaryPrimitives.WriteUInt32BigEndian(bytes.AsSpan(4 + classicalEncapsulation.Length), (uint)pqcEncapsulation.Length);
            pqcEncapsulation.CopyTo(bytes, 4 + classicalEncapsulation.Length + 4);

            return bytes;
        }

        /// <summary>The two shared secrets of a ciphertext, recovered with the recipient's private keys.</summary>
        private static (byte[] Classical, byte[] Pqc) Secrets(
            IHybridCiphertext ciphertext,
            IAsymmetricPrivateKey classicalPrivateKey,
            IAsymmetricPrivateKey kemPrivateKey)
        {
            return (
                HybridKeyAgreement.Agree(classicalPrivateKey.Content, ciphertext.ClassicalEncapsulation),
                new MlKemEncapsulation().Decapsulate(kemPrivateKey, ciphertext.PqcEncapsulation));
        }

        /// <summary>AES-256-GCM over the payload with a given key; the tag is the last 16 bytes.</summary>
        private static byte[] OpenByHand(IHybridCiphertext ciphertext, byte[] key)
        {
            var payload = ciphertext.Ciphertext;
            var plaintext = new byte[payload.Length - TagSize];

            using var aes = new AesGcm(key, TagSize);

            aes.Decrypt(ciphertext.Nonce, payload.AsSpan(0, plaintext.Length), payload.AsSpan(plaintext.Length), plaintext);

            return plaintext;
        }

        private static byte[] EnvelopeKek(
            PqcEnvelopedEncryptedData enveloped,
            IAsymmetricPrivateKey classicalPrivateKey,
            IAsymmetricPrivateKey kemPrivateKey,
            byte[] context)
        {
            var classicalSecret = HybridKeyAgreement.Agree(classicalPrivateKey.Content, enveloped.ClassicalEncapsulation);
            var pqcSecret = new MlKemEncapsulation().Decapsulate(kemPrivateKey, enveloped.Encapsulation);

            return new Sp800108HmacCounterKeyDerivationFunction().DeriveKey(Concat(classicalSecret, pqcSecret), 32, "HybridKey"u8, context);
        }

        /// <summary>Unwraps the DEK with a given key wrapping key, then opens the data with the DEK.</summary>
        private static byte[] OpenEnvelopeByHand(PqcEnvelopedEncryptedData enveloped, byte[] kek)
        {
            var dek = new byte[enveloped.WrappedDek.Length];

            using (var aes = new AesGcm(kek, TagSize))
            {
                aes.Decrypt(enveloped.KekNonce, enveloped.WrappedDek, enveloped.KekTag, dek, enveloped.Aad);
            }

            var plaintext = new byte[enveloped.Encrypted.Length];

            using (var aes = new AesGcm(dek, TagSize))
            {
                aes.Decrypt(enveloped.DataNonce, enveloped.Encrypted, enveloped.DataTag, plaintext, enveloped.Aad);
            }

            return plaintext;
        }
    }
}
