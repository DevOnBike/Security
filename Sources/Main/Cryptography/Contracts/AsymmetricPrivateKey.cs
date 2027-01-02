using DevOnBike.Heimdall.Cryptography.Abstractions;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Pkcs;
using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;
using DevOnBike.Heimdall.Primitives;

namespace DevOnBike.Heimdall.Cryptography.Contracts
{
    /// <summary>
    /// A private key: an algorithm name and the encoded key. The factories that take a key object of Bouncy Castle or
    /// .NET encode it as DER PKCS#8 PrivateKeyInfo.
    /// <para>
    /// <see cref="Content"/> is the array the key holds, and <see cref="Dispose"/> overwrites it with zeros. Dispose
    /// the key when it is no longer needed, and do not keep the array beyond that.
    /// </para>
    /// <para>
    /// The factories that take a key object keep the encoding in an array that the garbage collector never moves, so the
    /// wipe removes the copy the key holds. <see cref="Create(string, byte[])"/> keeps the array of the caller as it is.
    /// </para>
    /// </summary>
    public class AsymmetricPrivateKey : IAsymmetricPrivateKey
    {
        /// <inheritdoc />
        public string AlgorithmName { get; }

        /// <inheritdoc />
        public byte[] Content { get; }

        // No code of the library calls this. It stays for code that makes the object through a constructor that is not
        // public, as it could before the library was compiled with nullable reference types.
        private AsymmetricPrivateKey()
        {
            AlgorithmName = null!;
            Content = null!;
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

        /// <summary>
        /// For an encoding that this library has just made and that nobody else holds: copies it into an array that the
        /// garbage collector never moves (so <see cref="Dispose"/> wipes the only copy the key keeps) and wipes
        /// <paramref name="encoded"/>. The library that made the encoding can have left copies of its own.
        /// </summary>
        internal static AsymmetricPrivateKey CreateOwned(string algorithmName, byte[] encoded)
        {
            return new AsymmetricPrivateKey(algorithmName, SecretBytes.Own(encoded));
        }

        public static AsymmetricPrivateKey Create(MLKemPrivateKeyParameters privateKey)
        {
            if (!privateKey.IsPrivate)
            {
                throw new InvalidOperationException("provided key is public but should be private");
            }

            var keyInfo = PrivateKeyInfoFactory.CreatePrivateKeyInfo(privateKey);

            return CreateOwned(privateKey.Parameters.Name, keyInfo.GetDerEncoded());
        }

        public static AsymmetricPrivateKey Create(MLDsaPrivateKeyParameters privateKey)
        {
            if (!privateKey.IsPrivate)
            {
                throw new InvalidOperationException("provided key is public but should be private");
            }

            var keyInfo = PrivateKeyInfoFactory.CreatePrivateKeyInfo(privateKey);

            return CreateOwned(privateKey.Parameters.Name, keyInfo.GetDerEncoded());
        }

        public static AsymmetricPrivateKey Create(SlhDsaPrivateKeyParameters privateKey)
        {
            if (!privateKey.IsPrivate)
            {
                throw new InvalidOperationException("provided key is public but should be private");
            }

            var keyInfo = PrivateKeyInfoFactory.CreatePrivateKeyInfo(privateKey);

            return CreateOwned(privateKey.Parameters.Name, keyInfo.GetDerEncoded());
        }

        public static AsymmetricPrivateKey Create(Ed25519PrivateKeyParameters privateKey)
        {
            var keyInfo = PrivateKeyInfoFactory.CreatePrivateKeyInfo(privateKey);

            return CreateOwned("Ed25519", keyInfo.GetDerEncoded());
        }

        public static AsymmetricPrivateKey Create(X25519PrivateKeyParameters privateKey)
        {
            var keyInfo = PrivateKeyInfoFactory.CreatePrivateKeyInfo(privateKey);

            return CreateOwned("X25519", keyInfo.GetDerEncoded());
        }

        public static AsymmetricPrivateKey Create(ECPrivateKeyParameters privateKey)
        {
            if (!privateKey.IsPrivate)
            {
                throw new InvalidOperationException("provided key is public but should be private");
            }

            var keyInfo = PrivateKeyInfoFactory.CreatePrivateKeyInfo(privateKey);

            return CreateOwned(privateKey.AlgorithmName, keyInfo.GetDerEncoded());
        }
        
        [Experimental("SYSLIB5006")]
        public static AsymmetricPrivateKey Create(MLKem mlKem)
        {
            return CreateOwned(mlKem.Algorithm.Name, mlKem.ExportPkcs8PrivateKey());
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