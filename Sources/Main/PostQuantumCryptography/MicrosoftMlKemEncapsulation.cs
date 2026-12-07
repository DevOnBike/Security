using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;
using DevOnBike.Heimdall.Cryptography.Abstractions;
using DevOnBike.Heimdall.PostQuantumCryptography.Abstractions;
using DevOnBike.Heimdall.PostQuantumCryptography.Contracts;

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

            kem.Encapsulate(out var ciphertext, out var sharedSecret);

            return KeyEncapsulationResult.Create(sharedSecret, ciphertext);
        }

        /// <inheritdoc />
        public byte[] Decapsulate(IAsymmetricPrivateKey privateKey, byte[] encapsulation)
        {
            using var kem = MLKem.ImportPkcs8PrivateKey(privateKey.Content);

            return kem.Decapsulate(encapsulation);
        }
    }
}
