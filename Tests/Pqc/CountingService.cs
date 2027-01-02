using DevOnBike.Heimdall.Cryptography;
using DevOnBike.Heimdall.Cryptography.Abstractions;
using DevOnBike.Heimdall.PostQuantumCryptography;
using DevOnBike.Heimdall.Randomization;

namespace DevOnBike.Security.Tests.Pqc
{
    /// <summary>Counts which of the key derivations that a subclass can override were called.</summary>
    internal sealed class CountingService(IAsymmetricKeyPair classical, IAsymmetricKeyPair kem, bool acceptLegacy)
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

#pragma warning disable CS0672, CS0618 // the overload that only reads envelopes written before 11.2.0
        protected override byte[] DeriveKey(byte[] data)
        {
            LegacyDerivations++;

            return base.DeriveKey(data);
        }
#pragma warning restore CS0672, CS0618

        protected override byte[] CreateLegacyKeyWrappingKeyForDecryption(byte[] pqcEncapsulation, byte[] classicalEncapsulation)
        {
            LegacyKeyRecoveries++;

            return base.CreateLegacyKeyWrappingKeyForDecryption(pqcEncapsulation, classicalEncapsulation);
        }
    }
}
