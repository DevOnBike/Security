using System.Diagnostics.CodeAnalysis;
using DevOnBike.Heimdall.Cryptography.Abstractions;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.X509;

namespace DevOnBike.Heimdall.Cryptography.Contracts
{
    public class AsymmetricPublicKey : IAsymmetricPublicKey
    {
        public string AlgorithmName { get; }

        public byte[] Content { get; }

        private AsymmetricPublicKey()
        {
        }

        private AsymmetricPublicKey(string algorithmName, byte[] content)
        {
            AlgorithmName = algorithmName;
            Content = content;
        }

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