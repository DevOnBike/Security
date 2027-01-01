using DevOnBike.Heimdall.Cryptography.Abstractions;
using DevOnBike.Heimdall.Cryptography.Contracts;
using DevOnBike.Heimdall.Randomization;
using Org.BouncyCastle.Pqc.Crypto.Lms;
using Org.BouncyCastle.Security;

namespace DevOnBike.Heimdall.PostQuantumCryptography
{
    /// <summary>
    /// Generates HSS/LMS (NIST SP 800-208, RFC 8554) stateful hash-based key pairs
    /// using Bouncy Castle. Defaults to a single LMS level with tree height 10
    /// (2^10 = 1024 signatures) and SHA-256/192-bit Winternitz w=4 OTS.
    /// Keys travel as the RFC 8554 binary encodings (not PKCS#8/SPKI) — the private
    /// key encoding INCLUDES the signature counter; see <c>IStatefulSigner</c> for
    /// the state-management contract.
    /// </summary>
    public sealed class HssKeysGenerator : IAsymmetricKeyPairGenerator
    {
        private readonly LmsParameters[] _parameters;
        private readonly SecureRandom _random;

        public HssKeysGenerator(SecureRandom random, params LmsParameters[] parameters)
        {
            _random = random;
            _parameters = parameters;
        }

        public HssKeysGenerator() : this(
            RecommendedSecureRandom.Instance,
            new LmsParameters(LMSigParameters.lms_sha256_n32_h10, LMOtsParameters.sha256_n32_w4))
        {
        }

        /// <inheritdoc />
        public IAsymmetricKeyPair GenerateKeyPair()
        {
            var generator = new HssKeyPairGenerator();

            generator.Init(new HssKeyGenerationParameters(_parameters, _random));

            var keyPair = generator.GenerateKeyPair();
            var privateKey = (HssPrivateKeyParameters)keyPair.Private;
            var publicKey = (HssPublicKeyParameters)keyPair.Public;

            return AsymmetricKeyPair.Create(
                AsymmetricPublicKey.Create("HSS/LMS", publicKey.GetEncoded()),
                AsymmetricPrivateKey.CreateOwned("HSS/LMS", privateKey.GetEncoded()));
        }
    }
}
