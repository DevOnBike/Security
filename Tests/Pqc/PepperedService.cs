using DevOnBike.Heimdall.Cryptography;
using DevOnBike.Heimdall.Cryptography.Abstractions;
using DevOnBike.Heimdall.PostQuantumCryptography;
using DevOnBike.Heimdall.Randomization;

namespace DevOnBike.Security.Tests.Pqc
{
    /// <summary>Adds a value of its own to each key derivation, as a caller's subclass does.</summary>
    internal sealed class PepperedService(IAsymmetricKeyPair classical, IAsymmetricKeyPair kem, byte[] pepper)
        : PqcEnvelopedCryptoService(classical, kem, new Sp800108HmacCounterKeyDerivationFunction(), new MlKemEncapsulation(), new DefaultRandom())
    {
        protected override byte[] DeriveKey(byte[] data, byte[] context)
        {
            return base.DeriveKey([.. data, .. pepper], context);
        }

#pragma warning disable CS0672, CS0618 // the overload that only reads envelopes written before 11.2.0
        protected override byte[] DeriveKey(byte[] data)
        {
            return base.DeriveKey([.. data, .. pepper]);
        }
#pragma warning restore CS0672, CS0618
    }
}
