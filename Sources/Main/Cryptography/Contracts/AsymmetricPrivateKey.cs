using DevOnBike.Heimdall.Cryptography.Abstractions;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Pkcs;
using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;

namespace DevOnBike.Heimdall.Cryptography.Contracts
{
    /// <summary>
    /// A private key: an algorithm name and the encoded key. The factories that take a key object of Bouncy Castle or
    /// .NET encode it as DER PKCS#8 PrivateKeyInfo.
    /// <para>
    /// <see cref="Content"/> is the array the key holds, and <see cref="Dispose"/> overwrites it with zeros. Dispose
    /// the key when it is no longer needed, and do not keep the array beyond that.
    /// </para>
    /// </summary>
    public class AsymmetricPrivateKey : IAsymmetricPrivateKey
    {
        /// <inheritdoc />
        public string AlgorithmName { get; }

        /// <inheritdoc />
        public byte[] Content { get; }

        private AsymmetricPrivateKey()
        {
        }

        private AsymmetricPrivateKey(string algorithmName, byte[] content)
        {
            AlgorithmName = algorithmName;
            Content = content;
        }

        /// <summary>
        /// Wraps an already encoded private key, for example one read from a key store. The array is kept, not copied:
        /// <see cref="Dispose"/> wipes the caller's array, and a change of the array changes the key. Neither argument is
        /// examined here: whether the array is a key of that algorithm shows only when the key is used.
        /// </summary>
        public static AsymmetricPrivateKey Create(string algorithmName, byte[] content)
        {
            return new AsymmetricPrivateKey(algorithmName, content);
        }

        public static AsymmetricPrivateKey Create(MLKemPrivateKeyParameters privateKey)
        {
            if (!privateKey.IsPrivate)
            {
                throw new InvalidOperationException("provided key is public but should be private");
            }

            var keyInfo = PrivateKeyInfoFactory.CreatePrivateKeyInfo(privateKey);

            return Create(privateKey.Parameters.Name, keyInfo.GetDerEncoded());
        }

        public static AsymmetricPrivateKey Create(MLDsaPrivateKeyParameters privateKey)
        {
            if (!privateKey.IsPrivate)
            {
                throw new InvalidOperationException("provided key is public but should be private");
            }

            var keyInfo = PrivateKeyInfoFactory.CreatePrivateKeyInfo(privateKey);

            return Create(privateKey.Parameters.Name, keyInfo.GetDerEncoded());
        }

        public static AsymmetricPrivateKey Create(SlhDsaPrivateKeyParameters privateKey)
        {
            if (!privateKey.IsPrivate)
            {
                throw new InvalidOperationException("provided key is public but should be private");
            }

            var keyInfo = PrivateKeyInfoFactory.CreatePrivateKeyInfo(privateKey);

            return Create(privateKey.Parameters.Name, keyInfo.GetDerEncoded());
        }

        public static AsymmetricPrivateKey Create(Ed25519PrivateKeyParameters privateKey)
        {
            var keyInfo = PrivateKeyInfoFactory.CreatePrivateKeyInfo(privateKey);

            return Create("Ed25519", keyInfo.GetDerEncoded());
        }

        public static AsymmetricPrivateKey Create(X25519PrivateKeyParameters privateKey)
        {
            var keyInfo = PrivateKeyInfoFactory.CreatePrivateKeyInfo(privateKey);

            return Create("X25519", keyInfo.GetDerEncoded());
        }

        public static AsymmetricPrivateKey Create(ECPrivateKeyParameters privateKey)
        {
            if (!privateKey.IsPrivate)
            {
                throw new InvalidOperationException("provided key is public but should be private");
            }

            var keyInfo = PrivateKeyInfoFactory.CreatePrivateKeyInfo(privateKey);

            return Create(privateKey.AlgorithmName, keyInfo.GetDerEncoded());
        }
        
        [Experimental("SYSLIB5006")]
        public static AsymmetricPrivateKey Create(MLKem mlKem)
        {
            var privateKey = mlKem.ExportPkcs8PrivateKey();

            return Create(mlKem.Algorithm.Name, privateKey);
        }

        /// <summary>Overwrites <see cref="Content"/> with zeros. Does not throw.</summary>
        public void Dispose()
        {
            try
            {
                CryptographicOperations.ZeroMemory(Content);
            }
            catch
            {
                // CA1065: Do not raise exceptions in unexpected locations
            }
        }
    }
}