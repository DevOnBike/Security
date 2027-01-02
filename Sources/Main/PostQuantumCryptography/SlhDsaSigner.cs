using DevOnBike.Heimdall.Cryptography;
using DevOnBike.Heimdall.Cryptography.Abstractions;
using DevOnBike.Heimdall.Randomization;
using Microsoft.AspNetCore.DataProtection;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Security;

namespace DevOnBike.Heimdall.PostQuantumCryptography
{
    /// <summary>
    /// SLH-DSA (FIPS 205) signatures using Bouncy Castle.
    /// Defaults to the pure SLH-DSA-SHA2-128s parameter set.
    /// Keys are exchanged as DER: PKCS#8 PrivateKeyInfo / SubjectPublicKeyInfo
    /// (the format produced by <see cref="SlhDsaKeysGenerator"/>).
    /// </summary>
    public class SlhDsaSigner : ISigner
    {
        private readonly SlhDsaParameters _parameters;
        private readonly SecureRandom _random;

        public SlhDsaSigner(SecureRandom random, SlhDsaParameters parameters)
        {
            _random = random;
            _parameters = parameters;
        }

        public SlhDsaSigner() : this(RecommendedSecureRandom.Instance, SlhDsaParameters.slh_dsa_sha2_128s)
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
