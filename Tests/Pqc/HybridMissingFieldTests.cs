using System.Security.Cryptography;
using System.Text;
using DevOnBike.Heimdall.Cryptography;
using DevOnBike.Heimdall.Cryptography.Abstractions;
using DevOnBike.Heimdall.Exceptions;
using DevOnBike.Heimdall.PostQuantumCryptography;
using DevOnBike.Heimdall.PostQuantumCryptography.Abstractions;
using DevOnBike.Heimdall.PostQuantumCryptography.Contracts;
using DevOnBike.Heimdall.Randomization;

namespace DevOnBike.Security.Tests.Pqc
{
    /// <summary>
    /// A ciphertext object of the two hybrid schemes comes out of a deserializer, and a field that the sender left out
    /// is <c>null</c> there. Such a ciphertext is hostile input, and the recipient refuses each missing field with a
    /// type that the interfaces state: <see cref="CryptographicException"/> for the payload, the wrapped key and the
    /// classical encapsulation, <see cref="ArgumentException"/> for a post-quantum encapsulation, a nonce or a tag (the
    /// type of a wrong length of these). Before 11.3.0 a missing payload or wrapped key gave a
    /// <see cref="NullReferenceException"/>. An object that the caller did not give at all (the ciphertext, a key) is
    /// an error of the caller: <see cref="ArgumentNullException"/>.
    /// </summary>
    public sealed class HybridMissingFieldTests
    {
        private const string Ec = "EC";
        private const string X25519 = "X25519";

        private static readonly byte[] Plaintext = Encoding.UTF8.GetBytes("payload of a ciphertext that lacks a field");
        private static readonly byte[] Aad = "record-7"u8.ToArray();

        private static readonly Lazy<IAsymmetricKeyPair> EcKeys = new(() => new EcdhKeysGenerator().GenerateKeyPair());
        private static readonly Lazy<IAsymmetricKeyPair> X25519Keys = new(() => new X25519KeysGenerator().GenerateKeyPair());
        private static readonly Lazy<IAsymmetricKeyPair> MlKemKeys = new(() => new MlKemKeysGenerator().GenerateKeyPair());

        // each field, and whether its absence is a defect of the ciphertext (true) or an ArgumentException (false)
        private static readonly (string Field, bool Cryptographic)[] HybridFields =
        [
            (nameof(IHybridCiphertext.ClassicalEncapsulation), true), (nameof(IHybridCiphertext.PqcEncapsulation), false),
            (nameof(IHybridCiphertext.Ciphertext), true), (nameof(IHybridCiphertext.Nonce), false)
        ];

        private static readonly (string Field, bool Cryptographic)[] EnvelopeFields =
        [
            (nameof(PqcEnvelopedEncryptedData.Encapsulation), false), (nameof(PqcEnvelopedEncryptedData.ClassicalEncapsulation), true),
            (nameof(PqcEnvelopedEncryptedData.WrappedDek), true), (nameof(PqcEnvelopedEncryptedData.KekNonce), false),
            (nameof(PqcEnvelopedEncryptedData.KekTag), false), (nameof(PqcEnvelopedEncryptedData.DataNonce), false),
            (nameof(PqcEnvelopedEncryptedData.DataTag), false), (nameof(PqcEnvelopedEncryptedData.Encrypted), true)
        ];

        public static TheoryData<string, string, bool, bool> HybridCases()
        {
            var data = new TheoryData<string, string, bool, bool>();

            foreach (var scheme in new[] { Ec, X25519 })
            {
                foreach (var (field, cryptographic) in HybridFields)
                {
                    data.Add(scheme, field, cryptographic, true);
                    data.Add(scheme, field, cryptographic, false);
                }
            }

            return data;
        }

        public static TheoryData<string, bool, bool> EnvelopeCases()
        {
            var data = new TheoryData<string, bool, bool>();

            foreach (var (field, cryptographic) in EnvelopeFields)
            {
                data.Add(field, cryptographic, true);
                data.Add(field, cryptographic, false);
            }

            return data;
        }

        private static void AssertRefused(Action decrypt, string field, bool cryptographic)
        {
            var error = Record.Exception(decrypt);

            Assert.NotNull(error);
            Assert.IsNotType<NullReferenceException>(error);

            if (field == nameof(PqcEnvelopedEncryptedData.WrappedDek))
            {
                Assert.IsType<AuthenticationTagMismatchException>(error); // as for a wrapped key that was changed
            }
            else if (cryptographic)
            {
                Assert.IsType<InvalidCiphertextException>(error);
            }
            else
            {
                Assert.IsAssignableFrom<ArgumentException>(error);
            }
        }

        [Theory]
        [MemberData(nameof(HybridCases))]
        public void HybridDecryptor_Should_RefuseACiphertextThatLacksAField_WithADocumentedException(string scheme, string field, bool cryptographic, bool acceptLegacy)
        {
            // Arrange
            var classical = scheme == Ec ? EcKeys.Value : X25519Keys.Value;
            var genuine = new HybridEncryptor().Encrypt(Plaintext, classical.Public, MlKemKeys.Value.Public);
            var decryptor = new HybridDecryptor(new MlKemEncapsulation(), acceptLegacy);

            byte[] Pick(string name, byte[] current) => name == field ? null : current;

            var forged = new HybridCiphertext
            {
                ClassicalEncapsulation = Pick(nameof(IHybridCiphertext.ClassicalEncapsulation), genuine.ClassicalEncapsulation),
                PqcEncapsulation = Pick(nameof(IHybridCiphertext.PqcEncapsulation), genuine.PqcEncapsulation),
                Ciphertext = Pick(nameof(IHybridCiphertext.Ciphertext), genuine.Ciphertext),
                Nonce = Pick(nameof(IHybridCiphertext.Nonce), genuine.Nonce)
            };

            // control: the ciphertext with all its fields opens
            Assert.Equal(Plaintext, decryptor.Decrypt(genuine, classical.Private, MlKemKeys.Value.Private));

            // Act, Assert
            AssertRefused(() => decryptor.Decrypt(forged, classical.Private, MlKemKeys.Value.Private), field, cryptographic);
        }

        [Fact]
        public void HybridDecryptor_Should_RefuseAnObjectThatTheCallerDidNotGive_WithArgumentNullException()
        {
            var genuine = new HybridEncryptor().Encrypt(Plaintext, EcKeys.Value.Public, MlKemKeys.Value.Public);
            var decryptor = new HybridDecryptor();

            Assert.Equal("hybridCiphertext", Assert.Throws<ArgumentNullException>(() => decryptor.Decrypt(null, EcKeys.Value.Private, MlKemKeys.Value.Private)).ParamName);
            Assert.Equal("classicalPrivateKey", Assert.Throws<ArgumentNullException>(() => decryptor.Decrypt(genuine, null, MlKemKeys.Value.Private)).ParamName);
            Assert.Equal("pqcPrivateKey", Assert.Throws<ArgumentNullException>(() => decryptor.Decrypt(genuine, EcKeys.Value.Private, null)).ParamName);
        }

        [Theory]
        [MemberData(nameof(EnvelopeCases))]
        public void EnvelopeService_Should_RefuseAnEnvelopeThatLacksAField_WithADocumentedException(string field, bool cryptographic, bool acceptLegacy)
        {
            // Arrange
            var service = Service(acceptLegacy);
            var genuine = service.Encrypt(Plaintext, Aad);

            byte[] Pick(string name, byte[] current) => name == field ? null : current;

            var forged = new PqcEnvelopedEncryptedData
            {
                Encapsulation = Pick(nameof(PqcEnvelopedEncryptedData.Encapsulation), genuine.Encapsulation),
                ClassicalEncapsulation = Pick(nameof(PqcEnvelopedEncryptedData.ClassicalEncapsulation), genuine.ClassicalEncapsulation),
                WrappedDek = Pick(nameof(PqcEnvelopedEncryptedData.WrappedDek), genuine.WrappedDek),
                KekNonce = Pick(nameof(PqcEnvelopedEncryptedData.KekNonce), genuine.KekNonce),
                KekTag = Pick(nameof(PqcEnvelopedEncryptedData.KekTag), genuine.KekTag),
                DataNonce = Pick(nameof(PqcEnvelopedEncryptedData.DataNonce), genuine.DataNonce),
                DataTag = Pick(nameof(PqcEnvelopedEncryptedData.DataTag), genuine.DataTag),
                Encrypted = Pick(nameof(PqcEnvelopedEncryptedData.Encrypted), genuine.Encrypted),
                Aad = genuine.Aad
            };

            // control: the envelope with all its fields opens
            Assert.Equal(Plaintext, service.Decrypt(genuine));

            // Act, Assert
            AssertRefused(() => service.Decrypt(forged), field, cryptographic);
        }

        // The ciphertext is an object of the caller's own type, and a property can give another value at its next
        // read. The recipient reads each field one time, so the value that it checked is the value that it uses.
        [Theory]
        [InlineData(true)]
        [InlineData(false)]
        public void HybridDecryptor_Should_ReadThePayloadOneTime(bool acceptLegacy)
        {
            var genuine = new HybridEncryptor().Encrypt(Plaintext, EcKeys.Value.Public, MlKemKeys.Value.Public);
            var unstable = new UnstableHybridCiphertext(genuine);

            // a ciphertext that is null at its second read decrypts: nobody reads it a second time
            Assert.Equal(Plaintext, new HybridDecryptor(new MlKemEncapsulation(), acceptLegacy).Decrypt(unstable, EcKeys.Value.Private, MlKemKeys.Value.Private));
            Assert.Equal(1, unstable.ReadsOfTheCiphertext);
        }

        // A missing payload is refused before the key agreement: no secret buffer exists for a ciphertext that cannot
        // be opened. The control is a ciphertext with a changed payload, which does get that far.
        [Fact]
        public void AMissingPayload_Should_BeRefused_BeforeASecretBufferExists()
        {
            var service = Service(acceptLegacy: true);
            var envelope = service.Encrypt(Plaintext, Aad);
            var message = new HybridEncryptor().Encrypt(Plaintext, EcKeys.Value.Public, MlKemKeys.Value.Public);
            var decryptor = new HybridDecryptor();

            HybridCiphertext Message(byte[] ciphertext) => new()
            {
                ClassicalEncapsulation = message.ClassicalEncapsulation, PqcEncapsulation = message.PqcEncapsulation, Ciphertext = ciphertext, Nonce = message.Nonce
            };

            PqcEnvelopedEncryptedData Envelope(byte[] encrypted) => new()
            {
                Encapsulation = envelope.Encapsulation, ClassicalEncapsulation = envelope.ClassicalEncapsulation, WrappedDek = envelope.WrappedDek,
                KekNonce = envelope.KekNonce, KekTag = envelope.KekTag, DataNonce = envelope.DataNonce, DataTag = envelope.DataTag, Encrypted = encrypted, Aad = envelope.Aad
            };

            int BuffersOf(Action decrypt)
            {
                using var ledger = SecretBufferLedger.Start();

                Assert.IsAssignableFrom<CryptographicException>(Record.Exception(decrypt));

                return ledger.Buffers.Count;
            }

            var changedPayload = message.Ciphertext.ToArray();
            var changedData = envelope.Encrypted.ToArray();

            changedPayload[^1] ^= 1;
            changedData[^1] ^= 1;

            Assert.NotEqual(0, BuffersOf(() => decryptor.Decrypt(Message(changedPayload), EcKeys.Value.Private, MlKemKeys.Value.Private)));
            Assert.NotEqual(0, BuffersOf(() => service.Decrypt(Envelope(changedData))));

            Assert.Equal(0, BuffersOf(() => decryptor.Decrypt(Message(null), EcKeys.Value.Private, MlKemKeys.Value.Private)));
            Assert.Equal(0, BuffersOf(() => service.Decrypt(Envelope(null))));
        }

        // Associated data is the one field that an envelope can lack: Encrypt takes null for it.
        [Fact]
        public void EnvelopeService_Should_OpenAnEnvelopeWithoutAssociatedData()
        {
            var service = Service(acceptLegacy: true);

            Assert.Equal(Plaintext, service.Decrypt(service.Encrypt(Plaintext, null)));
        }

        [Fact]
        public void EnvelopeService_Should_RefuseAnEnvelopeThatTheCallerDidNotGive_WithArgumentNullException()
        {
            Assert.Equal("encrypted", Assert.Throws<ArgumentNullException>(() => Service(acceptLegacy: true).Decrypt(null)).ParamName);
        }

        private static PqcEnvelopedCryptoService Service(bool acceptLegacy) => new(
            EcKeys.Value,
            MlKemKeys.Value,
            new Sp800108HmacCounterKeyDerivationFunction(),
            new MlKemEncapsulation(),
            new DefaultRandom(),
            acceptLegacy);
    }
}
