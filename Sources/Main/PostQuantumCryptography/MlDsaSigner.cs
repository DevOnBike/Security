using DevOnBike.Heimdall.Cryptography;
using DevOnBike.Heimdall.Cryptography.Abstractions;
using DevOnBike.Heimdall.Randomization;
using Microsoft.AspNetCore.DataProtection;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Security;

namespace DevOnBike.Heimdall.PostQuantumCryptography
{
    /// <summary>
    /// ML-DSA (FIPS 204) signatures using Bouncy Castle.
    /// Defaults to the pure (non pre-hash) ML-DSA-87 parameter set, per NIST guidance
    /// that pure ML-DSA is the preferred variant unless the protocol requires pre-hashing.
    /// Keys are exchanged as DER: PKCS#8 PrivateKeyInfo / SubjectPublicKeyInfo
    /// (the format produced by <see cref="MlDsaKeysGenerator"/>).
    /// </summary>
    public class MlDsaSigner : ISigner
    {
        private readonly MLDsaParameters _parameters;
        private readonly SecureRandom _random;

        public MlDsaSigner(SecureRandom random, MLDsaParameters parameters)
        {
            _random = random;
            _parameters = parameters;
        }

        public MlDsaSigner() : this(RecommendedSecureRandom.Instance, MLDsaParameters.ml_dsa_87)
        {
        }

        /// <inheritdoc />
        public byte[] CreateSignature(byte[] data, byte[] privateKey)
        {
            var key = PrivateKeyFactory.CreateKey(privateKey);
            var signer = SignerUtilities.InitSigner(_parameters.Name, forSigning: true, key, _random);

            signer.BlockUpdate(data);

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
            var key = PublicKeyFactory.CreateKey(publicKey);
            var verifier = SignerUtilities.InitSigner(_parameters.Name, forSigning: false, key, null);

            verifier.BlockUpdate(data);

            return verifier.VerifySignature(signature);
        }

        /// <inheritdoc />
        public bool VerifySignature(byte[] data, byte[] signature, IAsymmetricKeyPair keyPair)
        {
            return VerifySignature(data, signature, keyPair.Public.Content);
        }
    }
}
