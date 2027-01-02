using DevOnBike.Heimdall.Cryptography.Abstractions;
using DevOnBike.Heimdall.PostQuantumCryptography;
using DevOnBike.Heimdall.Randomization;

namespace DevOnBike.Security.Tests
{
    /// <summary>
    /// Records each key that the service makes, and if its array can move. It can also make the service use a data key of another
    /// length, or fail in the key agreement.
    /// </summary>
    internal sealed class WatchingService(IAsymmetricKeyPair classical, IAsymmetricKeyPair kem, IKeyDerivationFunction kdf, int dataKeyLength = 32)
        : PqcEnvelopedCryptoService(classical, kem, kdf, new MlKemEncapsulation(), new DefaultRandom())
    {
        public List<(string Name, byte[] Bytes, bool NeverMoved)> Keys { get; } = [];

        public bool FailKeyAgreement { get; init; }

        protected override (byte[] wrappingKey, byte[] pqcEncapsulation, byte[] classicalEncapsulation) CreateKeyWrappingKeyForEncryption()
        {
            return FailKeyAgreement ? throw new InvalidOperationException("the key agreement failed") : base.CreateKeyWrappingKeyForEncryption();
        }

        public List<byte[]> RandomForTheDataKey { get; } = [];

        protected override byte[] GenerateRandomBytes(int size)
        {
            var random = base.GenerateRandomBytes(size == 32 ? dataKeyLength : size);

            if (size == 32)
            {
                RandomForTheDataKey.Add(random);
            }

            return random;
        }

        protected override byte[] DeriveKey(byte[] data, byte[] context)
        {
            Keys.Add(("the combined secret", data, SecretMemoryTests.NeverMoves(data)));

            var key = base.DeriveKey(data, context);

            Keys.Add(("the key encryption key", key, SecretMemoryTests.NeverMoves(key)));

            return key;
        }

#pragma warning disable CS0672, CS0618 // the overload that only reads envelopes written before 11.2.0
        protected override byte[] DeriveKey(byte[] data)
        {
            var key = base.DeriveKey(data);

            Keys.Add(("the earlier key encryption key", key, SecretMemoryTests.NeverMoves(key)));

            return key;
        }
#pragma warning restore CS0672, CS0618

        protected override byte[] GenerateDataEncryptionKey()
        {
            var key = base.GenerateDataEncryptionKey();

            Keys.Add(("the data encryption key", key, SecretMemoryTests.NeverMoves(key)));

            return key;
        }
    }
}
