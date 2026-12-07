using DevOnBike.Heimdall.Cryptography.Abstractions;
using DevOnBike.Heimdall.Cryptography.Contracts;
using DevOnBike.Heimdall.Randomization;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Security;

namespace DevOnBike.Heimdall.PostQuantumCryptography
{
    /// <summary>
    /// SLH-DSA (FIPS 205, stateless hash-based signatures) key pair generation using Bouncy Castle.
    /// Defaults to SLH-DSA-SHA2-128s: NIST security category 1, small signatures, slower signing —
    /// the common choice for firmware/code signing where verification dominates.
    /// </summary>
    public sealed class SlhDsaKeysGenerator : IAsymmetricKeyPairGenerator
    {
        private readonly SlhDsaParameters _parameters;
        private readonly SecureRandom _random;

        public SlhDsaKeysGenerator(SecureRandom random, SlhDsaParameters parameters)
        {
            _random = random;
            _parameters = parameters;
        }

        public SlhDsaKeysGenerator() : this(RecommendedSecureRandom.Instance, SlhDsaParameters.slh_dsa_sha2_128s)
        {
        }

        /// <inheritdoc />
        public IAsymmetricKeyPair GenerateKeyPair()
        {
            var keyPair = GenerateKeyPairCore();
            var publicKey = (SlhDsaPublicKeyParameters)keyPair.Public;
            var privateKey = (SlhDsaPrivateKeyParameters)keyPair.Private;

            return AsymmetricKeyPair.Create(publicKey, privateKey);
        }

        private AsymmetricCipherKeyPair GenerateKeyPairCore()
        {
            var parameters = new SlhDsaKeyGenerationParameters(_random, _parameters);
            var generator = GeneratorUtilities.GetKeyPairGenerator("SLH-DSA");

            generator.Init(parameters);

            return generator.GenerateKeyPair();
        }
    }
}
