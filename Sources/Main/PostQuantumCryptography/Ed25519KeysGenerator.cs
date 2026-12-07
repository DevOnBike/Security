using DevOnBike.Heimdall.Cryptography.Abstractions;
using DevOnBike.Heimdall.Cryptography.Contracts;
using DevOnBike.Heimdall.Randomization;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Security;

namespace DevOnBike.Heimdall.PostQuantumCryptography
{
    /// <summary>
    /// Generates Ed25519 (RFC 8032 / FIPS 186-5 EdDSA) key pairs using Bouncy Castle.
    /// Ed25519 is the signing counterpart of X25519. Note NIST IR 8547: classical
    /// signatures are deprecated after 2030 — for new long-lived systems prefer
    /// ML-DSA or use Ed25519 alongside a PQC signature.
    /// Keys are exchanged as DER: SubjectPublicKeyInfo / PKCS#8 PrivateKeyInfo.
    /// </summary>
    public sealed class Ed25519KeysGenerator : IAsymmetricKeyPairGenerator
    {
        private readonly SecureRandom _random;

        public Ed25519KeysGenerator(SecureRandom random)
        {
            _random = random;
        }

        public Ed25519KeysGenerator() : this(RecommendedSecureRandom.Instance)
        {
        }

        /// <inheritdoc />
        public IAsymmetricKeyPair GenerateKeyPair()
        {
            var generator = new Ed25519KeyPairGenerator();

            generator.Init(new Ed25519KeyGenerationParameters(_random));

            var keyPair = generator.GenerateKeyPair();

            return AsymmetricKeyPair.Create(
                (Ed25519PublicKeyParameters)keyPair.Public,
                (Ed25519PrivateKeyParameters)keyPair.Private);
        }
    }
}
