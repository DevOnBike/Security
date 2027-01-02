using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;
using DevOnBike.Heimdall.Cryptography;
using DevOnBike.Heimdall.Cryptography.Abstractions;
using Microsoft.AspNetCore.DataProtection;

namespace DevOnBike.Heimdall.PostQuantumCryptography
{
    /// <summary>
    /// ML-DSA (FIPS 204) signatures using the built-in <see cref="MLDsa"/> class (.NET 10+).
    /// Platform support varies (recent Windows CNG or OpenSSL 3.5+); check
    /// <see cref="MLDsa.IsSupported"/> before use, or prefer the managed
    /// <see cref="MlDsaSigner"/> (Bouncy Castle), which works everywhere.
    /// Keys are exchanged as DER: PKCS#8 PrivateKeyInfo / SubjectPublicKeyInfo.
    /// </summary>
    [Experimental("SYSLIB5006")]
    public class MicrosoftMlDsaSigner : ISigner
    {
        /// <inheritdoc />
        public byte[] CreateSignature(byte[] data, byte[] privateKey)
        {
            using var mlDsa = MLDsa.ImportPkcs8PrivateKey(privateKey);

            return mlDsa.SignData(data);
        }

        /// <inheritdoc />
        public byte[] CreateSignature(byte[] data, ISecret privateKey)
        {
            return SigningWithSecret.Sign(this, data, privateKey);
        }

        /// <inheritdoc />
        public byte[] CreateSignature(byte[] data, IAsymmetricKeyPair keyPair)
        {
            return CreateSignature(data, keyPair.Private.Content);
        }

        /// <inheritdoc />
        public bool VerifySignature(byte[] data, byte[] signature, byte[] publicKey)
        {
            using var mlDsa = MLDsa.ImportSubjectPublicKeyInfo(publicKey);

            return mlDsa.VerifyData(data, signature);
        }

        /// <inheritdoc />
        public bool VerifySignature(byte[] data, byte[] signature, IAsymmetricKeyPair keyPair)
        {
            return VerifySignature(data, signature, keyPair.Public.Content);
        }
    }
}
