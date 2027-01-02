#if NET11_0_OR_GREATER
using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;
using DevOnBike.Heimdall.Cryptography.Abstractions;
using DevOnBike.Heimdall.PostQuantumCryptography.Abstractions;
using DevOnBike.Heimdall.PostQuantumCryptography.Contracts;
using DevOnBike.Heimdall.Primitives;
using Microsoft.AspNetCore.DataProtection;

namespace DevOnBike.Heimdall.PostQuantumCryptography
{
    /// <summary>
    /// Composite ML-KEM (draft-ietf-lamps-pq-composite-kem) key encapsulation using
    /// the built-in <see cref="CompositeMLKem"/> class (.NET 11, experimental).
    /// Unlike the manual hybrid combiner, a composite KEM performs the ML-KEM and
    /// classical encapsulations and the secret combination internally, producing one
    /// ciphertext and one shared secret. Defaults to ML-KEM-768 + ECDH P-256.
    /// Check <see cref="CompositeMLKem.IsAlgorithmSupported"/> before use.
    /// </summary>
    [Experimental("SYSLIB5006")]
    public class CompositeMlKemEncapsulation : IEncapsulation
    {
        private readonly CompositeMLKemAlgorithm _algorithm;

        public CompositeMlKemEncapsulation(CompositeMLKemAlgorithm algorithm)
        {
            _algorithm = algorithm;
        }

        public CompositeMlKemEncapsulation() : this(CompositeMLKemAlgorithm.MLKem768WithECDiffieHellmanP256)
        {
        }

        /// <inheritdoc />
        public IEncapsulationResult Encapsulate(IAsymmetricPublicKey publicKey)
        {
            using var kem = CompositeMLKem.ImportSubjectPublicKeyInfo(publicKey.Content);

            kem.Encapsulate(out var ciphertext, out var sharedSecret);

            // moved into an array that never moves; the array of the platform is wiped
            return KeyEncapsulationResult.Create(SecretBytes.Own(sharedSecret), ciphertext);
        }

        /// <inheritdoc />
        public byte[] Decapsulate(IAsymmetricPrivateKey privateKey, byte[] encapsulation)
        {
            using var kem = CompositeMLKem.ImportPkcs8PrivateKey(privateKey.Content);

            return SecretBytes.Own(kem.Decapsulate(encapsulation));
        }

        /// <inheritdoc />
        public byte[] Decapsulate(ISecret privateKey, byte[] encapsulation)
        {
            return DecapsulationWithSecret.Decapsulate(this, privateKey, encapsulation);
        }
    }
}
#endif
