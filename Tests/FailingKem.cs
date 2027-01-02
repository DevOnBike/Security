using DevOnBike.Heimdall.Cryptography.Abstractions;
using DevOnBike.Heimdall.PostQuantumCryptography.Abstractions;

namespace DevOnBike.Security.Tests
{
    /// <summary>A KEM that fails at the moment the classical shared secret exists already.</summary>
    internal sealed class FailingKem : IEncapsulation
    {
        public IEncapsulationResult Encapsulate(IAsymmetricPublicKey publicKey) => throw new InvalidOperationException("the KEM failed");

        public byte[] Decapsulate(IAsymmetricPrivateKey privateKey, byte[] encapsulation) => throw new InvalidOperationException("the KEM failed");
    }
}
