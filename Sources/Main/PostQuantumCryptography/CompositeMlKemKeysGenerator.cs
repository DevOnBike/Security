#if NET11_0_OR_GREATER
using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;
using DevOnBike.Heimdall.Cryptography.Abstractions;
using DevOnBike.Heimdall.Cryptography.Contracts;

namespace DevOnBike.Heimdall.PostQuantumCryptography
{
    /// <summary>
    /// Generates Composite ML-KEM key pairs (draft-ietf-lamps-pq-composite-kem)
    /// using the built-in <see cref="CompositeMLKem"/> class (.NET 11, experimental).
    /// A composite key binds the ML-KEM and the classical component into a single
    /// key pair and a single encapsulation. Defaults to ML-KEM-768 + ECDH P-256.
    /// Check <see cref="CompositeMLKem.IsAlgorithmSupported"/> before use.
    /// Keys are exchanged as DER: SubjectPublicKeyInfo / PKCS#8 PrivateKeyInfo.
    /// </summary>
    [Experimental("SYSLIB5006")]
    public class CompositeMlKemKeysGenerator : IAsymmetricKeyPairGenerator
    {
        private readonly CompositeMLKemAlgorithm _algorithm;

        public CompositeMlKemKeysGenerator(CompositeMLKemAlgorithm algorithm)
        {
            _algorithm = algorithm;
        }

        public CompositeMlKemKeysGenerator() : this(CompositeMLKemAlgorithm.MLKem768WithECDiffieHellmanP256)
        {
        }

        /// <inheritdoc />
        public IAsymmetricKeyPair GenerateKeyPair()
        {
            using var key = CompositeMLKem.GenerateKey(_algorithm);

            var pub = AsymmetricPublicKey.Create(_algorithm.Name, key.ExportSubjectPublicKeyInfo());
            var priv = AsymmetricPrivateKey.CreateOwned(_algorithm.Name, key.ExportPkcs8PrivateKey());

            return AsymmetricKeyPair.Create(pub, priv);
        }
    }
}
#endif
