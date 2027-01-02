using DevOnBike.Heimdall.Cryptography;
using DevOnBike.Heimdall.Cryptography.Abstractions;
using Microsoft.AspNetCore.DataProtection;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Security;
using BcEd25519Signer = Org.BouncyCastle.Crypto.Signers.Ed25519Signer;

namespace DevOnBike.Heimdall.PostQuantumCryptography
{
    /// <summary>
    /// Ed25519 (RFC 8032 / FIPS 186-5 EdDSA, PureEdDSA mode) signatures using
    /// Bouncy Castle. Deterministic — no per-signature randomness to get wrong.
    /// Pinned to the RFC 8032 test vectors in the test suite.
    /// Keys are exchanged as DER: PKCS#8 PrivateKeyInfo / SubjectPublicKeyInfo.
    /// </summary>
    public class Ed25519Signer : ISigner
    {
        /// <inheritdoc />
        public byte[] CreateSignature(byte[] data, byte[] privateKey)
        {
            var keyParams = (Ed25519PrivateKeyParameters)PrivateKeyFactory.CreateKey(privateKey);
            var signer = new BcEd25519Signer();

            signer.Init(true, keyParams);
            signer.BlockUpdate(data, 0, data.Length);

            return signer.GenerateSignature();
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
            var keyParams = (Ed25519PublicKeyParameters)PublicKeyFactory.CreateKey(publicKey);
            var signer = new BcEd25519Signer();

            signer.Init(false, keyParams);
            signer.BlockUpdate(data, 0, data.Length);

            return signer.VerifySignature(signature);
        }

        /// <inheritdoc />
        public bool VerifySignature(byte[] data, byte[] signature, IAsymmetricKeyPair keyPair)
        {
            return VerifySignature(data, signature, keyPair.Public.Content);
        }
    }
}
