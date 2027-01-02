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
    /// ML-KEM (FIPS 203) key encapsulation using the built-in <see cref="MLKem"/>
    /// class (.NET 10+) — interchangeable with the Bouncy Castle
    /// <see cref="MlKemEncapsulation"/> through <c>IEncapsulation</c>.
    /// Platform support varies; check <see cref="MLKem.IsSupported"/> before use.
    /// Keys are exchanged as DER: SubjectPublicKeyInfo / PKCS#8 PrivateKeyInfo.
    /// </summary>
    [Experimental("SYSLIB5006")]
    public class MicrosoftMlKemEncapsulation : IEncapsulation
    {
        /// <inheritdoc />
        public IEncapsulationResult Encapsulate(IAsymmetricPublicKey publicKey)
        {
            using var kem = MLKem.ImportSubjectPublicKeyInfo(publicKey.Content);

            var ciphertext = new byte[kem.Algorithm.CiphertextSizeInBytes];
            var sharedSecret = SecretBytes.Allocate(kem.Algorithm.SharedSecretSizeInBytes); // never moves; whoever takes the result wipes it

            try
            {
                kem.Encapsulate(ciphertext, sharedSecret);
            }
            catch
            {
                CryptographicOperations.ZeroMemory(sharedSecret);

                throw;
            }

            return KeyEncapsulationResult.Create(sharedSecret, ciphertext);
        }

        /// <inheritdoc />
        public byte[] Decapsulate(IAsymmetricPrivateKey privateKey, byte[] encapsulation)
        {
            using var kem = MLKem.ImportPkcs8PrivateKey(privateKey.Content);

            ArgumentNullException.ThrowIfNull(encapsulation);

            var sharedSecret = SecretBytes.Allocate(kem.Algorithm.SharedSecretSizeInBytes); // never moves; the caller wipes it

            try
            {
                kem.Decapsulate(encapsulation, sharedSecret);
            }
            catch
            {
                CryptographicOperations.ZeroMemory(sharedSecret);

                throw;
            }

            return sharedSecret;
        }

        /// <inheritdoc />
        public byte[] Decapsulate(ISecret privateKey, byte[] encapsulation)
        {
            return DecapsulationWithSecret.Decapsulate(this, privateKey, encapsulation);
        }
    }
}
