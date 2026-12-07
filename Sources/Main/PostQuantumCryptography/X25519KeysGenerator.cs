using DevOnBike.Heimdall.Cryptography.Abstractions;
using DevOnBike.Heimdall.Cryptography.Contracts;
using DevOnBike.Heimdall.Randomization;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Security;

namespace DevOnBike.Heimdall.PostQuantumCryptography
{
    /// <summary>
    /// X25519 (RFC 7748) key pair generation using Bouncy Castle.
    /// X25519 is the modern classical side for hybrid (PQC + classical) key establishment;
    /// .NET 11 also ships a native <c>X25519DiffieHellman</c> if you prefer platform crypto.
    /// </summary>
    public sealed class X25519KeysGenerator : IAsymmetricKeyPairGenerator
    {
        private readonly SecureRandom _random;

        public X25519KeysGenerator(SecureRandom random)
        {
            _random = random;
        }

        public X25519KeysGenerator() : this(RecommendedSecureRandom.Instance)
        {
        }

        /// <inheritdoc />
        public IAsymmetricKeyPair GenerateKeyPair()
        {
            var generator = new X25519KeyPairGenerator();

            generator.Init(new X25519KeyGenerationParameters(_random));

            var keyPair = generator.GenerateKeyPair();
            var publicKey = (X25519PublicKeyParameters)keyPair.Public;
            var privateKey = (X25519PrivateKeyParameters)keyPair.Private;

            return AsymmetricKeyPair.Create(publicKey, privateKey);
        }
    }
}
