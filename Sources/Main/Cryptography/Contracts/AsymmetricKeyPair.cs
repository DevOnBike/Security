using System.Diagnostics.CodeAnalysis;
using DevOnBike.Heimdall.Cryptography.Abstractions;
using Org.BouncyCastle.Crypto.Parameters;

namespace DevOnBike.Heimdall.Cryptography.Contracts
{
    public class AsymmetricKeyPair : IAsymmetricKeyPair
    {
        public IAsymmetricPublicKey Public { get; }

        public IAsymmetricPrivateKey Private { get; }

        private AsymmetricKeyPair()
        {

        }

        private AsymmetricKeyPair(IAsymmetricPublicKey publicKey, IAsymmetricPrivateKey privateKey)
        {
            Public = publicKey;
            Private = privateKey;
        }

        public static AsymmetricKeyPair Create(IAsymmetricPublicKey publicKey, IAsymmetricPrivateKey privateKey)
        {
            return new AsymmetricKeyPair(publicKey, privateKey);
        }

        public static AsymmetricKeyPair Create(MLKemPublicKeyParameters publicKey, MLKemPrivateKeyParameters privateKey)
        {
            var pub = AsymmetricPublicKey.Create(publicKey);
            var priv = AsymmetricPrivateKey.Create(privateKey);

            return new AsymmetricKeyPair(pub, priv);
        }

        public static AsymmetricKeyPair Create(MLDsaPublicKeyParameters publicKey, MLDsaPrivateKeyParameters privateKey)
        {
            var pub = AsymmetricPublicKey.Create(publicKey);
            var priv = AsymmetricPrivateKey.Create(privateKey);

            return new AsymmetricKeyPair(pub, priv);
        }

        public static AsymmetricKeyPair Create(SlhDsaPublicKeyParameters publicKey, SlhDsaPrivateKeyParameters privateKey)
        {
            var pub = AsymmetricPublicKey.Create(publicKey);
            var priv = AsymmetricPrivateKey.Create(privateKey);

            return new AsymmetricKeyPair(pub, priv);
        }

        public static AsymmetricKeyPair Create(Ed25519PublicKeyParameters publicKey, Ed25519PrivateKeyParameters privateKey)
        {
            var pub = AsymmetricPublicKey.Create(publicKey);
            var priv = AsymmetricPrivateKey.Create(privateKey);

            return new AsymmetricKeyPair(pub, priv);
        }

        public static AsymmetricKeyPair Create(X25519PublicKeyParameters publicKey, X25519PrivateKeyParameters privateKey)
        {
            var pub = AsymmetricPublicKey.Create(publicKey);
            var priv = AsymmetricPrivateKey.Create(privateKey);

            return new AsymmetricKeyPair(pub, priv);
        }

        public static AsymmetricKeyPair Create(ECPublicKeyParameters publicKey, ECPrivateKeyParameters privateKey)
        {
            var pub = AsymmetricPublicKey.Create(publicKey);
            var priv = AsymmetricPrivateKey.Create(privateKey);

            return new AsymmetricKeyPair(pub, priv);
        }
        
        [Experimental("SYSLIB5006")]
        public static AsymmetricKeyPair Create(System.Security.Cryptography.MLKem mlKem)
        {
            var publicKey = AsymmetricPublicKey.Create(mlKem);
            var privateKey = AsymmetricPrivateKey.Create(mlKem);

            return new AsymmetricKeyPair(publicKey, privateKey);
        }
    }
}

