using System.Security.Cryptography;
using DevOnBike.Heimdall.PostQuantumCryptography.Abstractions;
using DevOnBike.Heimdall.PostQuantumCryptography.Contracts;
using DevOnBike.Heimdall.Primitives;
using DevOnBike.Heimdall.Randomization;
using Microsoft.AspNetCore.DataProtection;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Security;

namespace DevOnBike.Heimdall.PostQuantumCryptography
{
    /// <summary>
    /// ML-KEM (FIPS 203) Key Encapsulation Mechanism using Bouncy Castle.
    /// Defaults to ML-KEM-768, the NIST primary recommendation.
    /// Keys are exchanged as DER: SubjectPublicKeyInfo / PKCS#8 PrivateKeyInfo.
    /// </summary>
    public class MlKemEncapsulation : IEncapsulation
    {
        private readonly MLKemParameters _parameters;
        private readonly SecureRandom _random;

        public MlKemEncapsulation(SecureRandom random, MLKemParameters parameters)
        {
            _random = random;
            _parameters = parameters;
        }

        public MlKemEncapsulation() : this(RecommendedSecureRandom.Instance, MLKemParameters.ml_kem_768)
        {
        }

        /// <inheritdoc />
        public IEncapsulationResult Encapsulate(Cryptography.Abstractions.IAsymmetricPublicKey publicKey)
        {
            var keyInfo = PublicKeyFactory.CreateKey(publicKey.Content);
            var keyParams = (MLKemPublicKeyParameters)keyInfo;
            var encapsulator = KemUtilities.GetEncapsulator(_parameters.Name);

            encapsulator.Init(new ParametersWithRandom(keyParams, _random));

            var encapsulation = new byte[encapsulator.EncapsulationLength];
            var secret = SecretBytes.Allocate(encapsulator.SecretLength); // never moves; whoever takes the result wipes it

            try
            {
                encapsulator.Encapsulate(encapsulation, secret);
            }
            catch
            {
                CryptographicOperations.ZeroMemory(secret);

                throw;
            }

            return KeyEncapsulationResult.Create(secret, encapsulation);
        }

        /// <inheritdoc />
        public byte[] Decapsulate(Cryptography.Abstractions.IAsymmetricPrivateKey privateKey, byte[] encapsulation)
        {
            var keyInfo = PrivateKeyFactory.CreateKey(privateKey.Content);
            var keyParams = (MLKemPrivateKeyParameters)keyInfo;
            var decapsulator = KemUtilities.GetDecapsulator(_parameters.Name);

            decapsulator.Init(new ParametersWithRandom(keyParams, _random));

            var secret = SecretBytes.Allocate(decapsulator.SecretLength); // never moves; the caller wipes it

            try
            {
                decapsulator.Decapsulate(encapsulation, secret);
            }
            catch
            {
                CryptographicOperations.ZeroMemory(secret);

                throw;
            }

            return secret;
        }

        /// <inheritdoc />
        public byte[] Decapsulate(ISecret privateKey, byte[] encapsulation)
        {
            return DecapsulationWithSecret.Decapsulate(this, privateKey, encapsulation);
        }
    }
}
