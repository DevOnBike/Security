using System.Diagnostics.CodeAnalysis;
using DevOnBike.Heimdall.Cryptography.Abstractions;
using Org.BouncyCastle.Crypto.Parameters;

namespace DevOnBike.Heimdall.Cryptography.Contracts
{
    /// <summary>
    /// A public and a private key held together. The factories that take key objects of Bouncy Castle or .NET encode
    /// them as DER: SubjectPublicKeyInfo and PKCS#8 PrivateKeyInfo.
    /// <para>
    /// The pair itself is not disposable. Dispose <see cref="Private"/> to wipe the private key.
    /// </para>
    /// </summary>
    public class AsymmetricKeyPair : IAsymmetricKeyPair
    {
        /// <inheritdoc />
        public IAsymmetricPublicKey Public { get; }

        /// <inheritdoc />
        public IAsymmetricPrivateKey Private { get; }

        // No code of the library calls this. It stays for code that makes the object through a constructor that is not
        // public, as it could before the library was compiled with nullable reference types.
        private AsymmetricKeyPair()
        {
            Public = null!;
            Private = null!;
        }

        private AsymmetricKeyPair(IAsymmetricPublicKey publicKey, IAsymmetricPrivateKey privateKey)
        {
            Public = publicKey;
            Private = privateKey;
        }

        /// <summary>Holds the two keys as they are given. Nothing checks that they belong together.</summary>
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
        
        /// <summary>
        /// Exports both keys of a .NET ML-KEM key object. The object must hold the private key; the pair does not
        /// depend on the object afterwards.
        /// </summary>
        [Experimental("SYSLIB5006")]
        public static AsymmetricKeyPair Create(System.Security.Cryptography.MLKem mlKem)
        {
            var publicKey = AsymmetricPublicKey.Create(mlKem);
            var privateKey = AsymmetricPrivateKey.Create(mlKem);

            return new AsymmetricKeyPair(publicKey, privateKey);
        }
    }
}

