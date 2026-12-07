using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Agreement;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Pkcs;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Utilities;
using Org.BouncyCastle.X509;

namespace DevOnBike.Heimdall.PostQuantumCryptography
{
    /// <summary>
    /// Classical half of the hybrid scheme: ephemeral-static key agreement
    /// (SP 800-56A) over either NIST EC curves or X25519 (RFC 7748).
    /// The ephemeral public key travels as DER SubjectPublicKeyInfo and is the
    /// "classical encapsulation" of the hybrid ciphertext.
    /// </summary>
    internal static class HybridKeyAgreement
    {
        /// <summary>
        /// Sender side: generates an ephemeral key pair matching the recipient's
        /// key type, agrees with the recipient's static public key and returns
        /// the shared secret plus the DER-encoded ephemeral public key.
        /// </summary>
        public static (byte[] SharedSecret, byte[] EphemeralPublicKey) Agree(byte[] recipientPublicKeyDer, SecureRandom random)
        {
            var recipientKey = PublicKeyFactory.CreateKey(recipientPublicKeyDer);

            switch (recipientKey)
            {
                case ECPublicKeyParameters ecKey:
                {
                    var generator = new ECKeyPairGenerator();

                    generator.Init(new ECKeyGenerationParameters(ecKey.Parameters, random));

                    var ephemeral = generator.GenerateKeyPair();
                    var secret = AgreeEc((ECPrivateKeyParameters)ephemeral.Private, ecKey);
                    var ephemeralDer = SubjectPublicKeyInfoFactory.CreateSubjectPublicKeyInfo(ephemeral.Public).GetDerEncoded();

                    return (secret, ephemeralDer);
                }
                case X25519PublicKeyParameters xKey:
                {
                    var generator = new X25519KeyPairGenerator();

                    generator.Init(new X25519KeyGenerationParameters(random));

                    var ephemeral = generator.GenerateKeyPair();
                    var secret = AgreeX25519((X25519PrivateKeyParameters)ephemeral.Private, xKey);
                    var ephemeralDer = SubjectPublicKeyInfoFactory.CreateSubjectPublicKeyInfo(ephemeral.Public).GetDerEncoded();

                    return (secret, ephemeralDer);
                }
                default:
                    throw new NotSupportedException(
                        $"Unsupported classical key type: {recipientKey.GetType().Name}. Use an EC or X25519 key.");
            }
        }

        /// <summary>
        /// Recipient side: agrees the recipient's static private key with the
        /// sender's ephemeral public key (the classical encapsulation).
        /// </summary>
        public static byte[] Agree(byte[] recipientPrivateKeyDer, byte[] ephemeralPublicKeyDer)
        {
            var privateKey = PrivateKeyFactory.CreateKey(recipientPrivateKeyDer);
            var ephemeralKey = PublicKeyFactory.CreateKey(ephemeralPublicKeyDer);

            return (privateKey, ephemeralKey) switch
            {
                (ECPrivateKeyParameters ec, ECPublicKeyParameters pub) => AgreeEc(ec, pub),
                (X25519PrivateKeyParameters x, X25519PublicKeyParameters pub) => AgreeX25519(x, pub),
                _ => throw new NotSupportedException(
                    $"Key type mismatch or unsupported classical keys: {privateKey.GetType().Name} / {ephemeralKey.GetType().Name}.")
            };
        }

        private static byte[] AgreeEc(ECPrivateKeyParameters privateKey, ECPublicKeyParameters publicKey)
        {
            var agreement = new ECDHBasicAgreement();

            agreement.Init(privateKey);

            var z = agreement.CalculateAgreement(publicKey);

            // fixed-width encoding: a leading zero byte must not shrink the secret
            return BigIntegers.AsUnsignedByteArray(agreement.GetFieldSize(), z);
        }

        private static byte[] AgreeX25519(X25519PrivateKeyParameters privateKey, X25519PublicKeyParameters publicKey)
        {
            var agreement = new X25519Agreement();

            agreement.Init(privateKey);

            var secret = new byte[agreement.AgreementSize];

            agreement.CalculateAgreement(publicKey, secret, 0);

            return secret;
        }
    }
}
