using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;
using DevOnBike.Heimdall.Cryptography;
using DevOnBike.Heimdall.Cryptography.Abstractions;
using Microsoft.AspNetCore.DataProtection;

namespace DevOnBike.Heimdall.PostQuantumCryptography
{
    /// <summary>
    /// SLH-DSA (FIPS 205) signatures using the built-in <see cref="SlhDsa"/> class (.NET 10+).
    /// Platform support varies (recent Windows CNG or OpenSSL 3.5+); check
    /// <see cref="SlhDsa.IsSupported"/> before use, or prefer the managed
    /// <see cref="SlhDsaSigner"/> (Bouncy Castle), which works everywhere.
    /// Keys are exchanged as DER: PKCS#8 PrivateKeyInfo / SubjectPublicKeyInfo.
    /// </summary>
    [Experimental("SYSLIB5006")]
    public class MicrosoftSlhDsaSigner : ISigner
    {
        /// <inheritdoc />
        public byte[] CreateSignature(byte[] data, byte[] privateKey)
        {
            using var slhDsa = SlhDsa.ImportPkcs8PrivateKey(privateKey);

            return slhDsa.SignData(data, Array.Empty<byte>());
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
            using var slhDsa = SlhDsa.ImportSubjectPublicKeyInfo(publicKey);

            return slhDsa.VerifyData(data, signature, Array.Empty<byte>());
        }

        /// <inheritdoc />
        public bool VerifySignature(byte[] data, byte[] signature, IAsymmetricKeyPair keyPair)
        {
            return VerifySignature(data, signature, keyPair.Public.Content);
        }
    }
}
