using System.Diagnostics.CodeAnalysis;
using DevOnBike.Heimdall.Cryptography.Abstractions;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.X509;

namespace DevOnBike.Heimdall.Cryptography.Contracts
{
    /// <summary>
    /// A public key: an algorithm name and the encoded key. The factories that take a key object of Bouncy Castle or
    /// .NET encode it as DER SubjectPublicKeyInfo.
    /// </summary>
    public class AsymmetricPublicKey : IAsymmetricPublicKey
    {
        /// <inheritdoc />
        public string AlgorithmName { get; }

        /// <inheritdoc />
        public byte[] Content { get; }

        // No code of the library calls this. It stays for code that makes the object through a constructor that is not
        // public, as it could before the library was compiled with nullable reference types.
        private AsymmetricPublicKey()
        {
            AlgorithmName = null!;
            Content = null!;
        }

        private AsymmetricPublicKey(string algorithmName, byte[] content)
        {
            AlgorithmName = algorithmName;
            Content = content;
        }

        /// <summary>
        /// Wraps an already encoded public key, for example one received from the other party. The array is kept, not
        /// copied. Neither argument is examined here: whether the array is a key of that algorithm shows only when the
        /// key is used.
        /// </summary>
        public static AsymmetricPublicKey Create(string algorithmName, byte[] content)
        {
            return new AsymmetricPublicKey(algorithmName, content);
        }

        public static AsymmetricPublicKey Create(MLKemPublicKeyParameters publicKey)
        {
            if (publicKey.IsPrivate)
            {
                throw new InvalidOperationException("provided key is private but should be public");
            }

            var keyInfo = SubjectPublicKeyInfoFactory.CreateSubjectPublicKeyInfo(publicKey);

            return Create(publicKey.Parameters.Name, keyInfo.GetDerEncoded());
        }

        public static AsymmetricPublicKey Create(MLDsaPublicKeyParameters publicKey)
        {
            if (publicKey.IsPrivate)
            {
                throw new InvalidOperationException("provided key is private but should be public");
            }

            var keyInfo = SubjectPublicKeyInfoFactory.CreateSubjectPublicKeyInfo(publicKey);

            return Create(publicKey.Parameters.Name, keyInfo.GetDerEncoded());
        }

        public static AsymmetricPublicKey Create(SlhDsaPublicKeyParameters publicKey)
        {
            if (publicKey.IsPrivate)
            {
                throw new InvalidOperationException("provided key is private but should be public");
            }

            var keyInfo = SubjectPublicKeyInfoFactory.CreateSubjectPublicKeyInfo(publicKey);

            return Create(publicKey.Parameters.Name, keyInfo.GetDerEncoded());
        }

        public static AsymmetricPublicKey Create(X25519PublicKeyParameters publicKey)
        {
            var keyInfo = SubjectPublicKeyInfoFactory.CreateSubjectPublicKeyInfo(publicKey);

            return Create("X25519", keyInfo.GetDerEncoded());
        }

        public static AsymmetricPublicKey Create(Ed25519PublicKeyParameters publicKey)
        {
            var keyInfo = SubjectPublicKeyInfoFactory.CreateSubjectPublicKeyInfo(publicKey);

            return Create("Ed25519", keyInfo.GetDerEncoded());
        }

        public static AsymmetricPublicKey Create(ECPublicKeyParameters publicKey)
        {
            if (publicKey.IsPrivate)
            {
                throw new InvalidOperationException("provided key is private but should be public");
            }

            var keyInfo = SubjectPublicKeyInfoFactory.CreateSubjectPublicKeyInfo(publicKey);

            return Create(publicKey.AlgorithmName, keyInfo.GetDerEncoded());
        }
        
        [Experimental("SYSLIB5006")]
        public static AsymmetricPublicKey Create(System.Security.Cryptography.MLKem mlKem)
        {
            var x509PublicKey = mlKem.ExportSubjectPublicKeyInfo();

            return Create(mlKem.Algorithm.Name, x509PublicKey);
        }
    }
}