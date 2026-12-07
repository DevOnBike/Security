#if NET11_0_OR_GREATER
using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;
using DevOnBike.Heimdall.PostQuantumCryptography;

namespace DevOnBike.Security.Tests.Pqc
{
    /// <summary>
    /// Tests for Composite ML-KEM (.NET 11, experimental SYSLIB5006).
    /// Skipped silently where the platform does not support the algorithm.
    /// </summary>
    public sealed class CompositeMlKemTests
    {
        [Fact]
        [Experimental("SYSLIB5006")]
        public void EncapsulateDecapsulate_Should_RecoverSameSharedSecret()
        {
            if (!CompositeMLKem.IsAlgorithmSupported(CompositeMLKemAlgorithm.MLKem768WithECDiffieHellmanP256))
            {
                return; // platform without Composite ML-KEM support
            }

            var keyPair = new CompositeMlKemKeysGenerator().GenerateKeyPair();
            var kem = new CompositeMlKemEncapsulation();

            var result = kem.Encapsulate(keyPair.Public);
            var recovered = kem.Decapsulate(keyPair.Private, result.Encapsulation);

            Assert.Equal(result.SharedSecret, recovered);
            Assert.NotEmpty(result.Encapsulation);
        }

        [Fact]
        [Experimental("SYSLIB5006")]
        public void Decapsulate_Should_NotReturnSameSecret_ForTamperedEncapsulation()
        {
            if (!CompositeMLKem.IsAlgorithmSupported(CompositeMLKemAlgorithm.MLKem768WithECDiffieHellmanP256))
            {
                return;
            }

            var keyPair = new CompositeMlKemKeysGenerator().GenerateKeyPair();
            var kem = new CompositeMlKemEncapsulation();

            var result = kem.Encapsulate(keyPair.Public);

            result.Encapsulation[0] ^= 0xFF;

            // ML-KEM uses implicit rejection (different secret); the classical component may throw instead
            try
            {
                var recovered = kem.Decapsulate(keyPair.Private, result.Encapsulation);

                Assert.NotEqual(result.SharedSecret, recovered);
            }
            catch (CryptographicException)
            {
                // also an acceptable rejection of a tampered ciphertext
            }
        }
    }
}
#endif
