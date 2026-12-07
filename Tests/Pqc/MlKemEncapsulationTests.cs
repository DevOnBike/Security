using System.Diagnostics.CodeAnalysis;
using DevOnBike.Heimdall.PostQuantumCryptography;

namespace DevOnBike.Security.Tests.Pqc
{
    /// <summary>
    /// Tests that the Bouncy Castle and platform-native ML-KEM implementations are
    /// interchangeable through <c>IEncapsulation</c> (shared DER key format and
    /// FIPS 203 ciphertexts).
    /// </summary>
    public sealed class MlKemEncapsulationTests
    {
        [Fact]
        [Experimental("SYSLIB5006")]
        public void MicrosoftEncapsulation_Should_Roundtrip_WhenPlatformSupportsIt()
        {
            if (!System.Security.Cryptography.MLKem.IsSupported)
            {
                return; // platform without ML-KEM support
            }

            var keyPair = new MlKemKeysGenerator().GenerateKeyPair(); // Bouncy Castle keys (DER)
            var kem = new MicrosoftMlKemEncapsulation();

            var result = kem.Encapsulate(keyPair.Public);
            var recovered = kem.Decapsulate(keyPair.Private, result.Encapsulation);

            Assert.Equal(result.SharedSecret, recovered);
        }

        [Fact]
        [Experimental("SYSLIB5006")]
        public void Implementations_Compare_ShouldWork()
        {
            if (!System.Security.Cryptography.MLKem.IsSupported)
            {
                return;
            }

            var keyPair = new MlKemKeysGenerator().GenerateKeyPair();
            var bouncyCastle = new MlKemEncapsulation();
            var microsoft = new MicrosoftMlKemEncapsulation();

            // encapsulate with one implementation, decapsulate with the other
            var fromBc = bouncyCastle.Encapsulate(keyPair.Public);
            Assert.Equal(fromBc.SharedSecret, microsoft.Decapsulate(keyPair.Private, fromBc.Encapsulation));

            var fromMs = microsoft.Encapsulate(keyPair.Public);
            Assert.Equal(fromMs.SharedSecret, bouncyCastle.Decapsulate(keyPair.Private, fromMs.Encapsulation));
        }
    }
}
