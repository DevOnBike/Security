using System.Buffers.Binary;
using System.Formats.Asn1;
using System.Security.Cryptography;
using DevOnBike.Heimdall.Primitives;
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
        /// <summary><c>id-ecPublicKey</c>, the type of every EC key that the sender side writes.</summary>
        private const string EcPublicKeyOid = "1.2.840.10045.2.1";

        /// <summary><c>id-X25519</c> (RFC 8410).</summary>
        private const string X25519Oid = "1.3.101.110";

        // What the sender side writes for a recipient key that Bouncy Castle reads as an EC key: id-ecPublicKey, and the
        // identifier of the recipient's own key when that is a GOST R 34.10 key (2001, 2012 with 256 and with 512 bits).
        private static readonly string[] EcKeyOids = [EcPublicKeyOid, "1.2.643.2.2.19", "1.2.643.7.1.1.1.1", "1.2.643.7.1.1.1.2"];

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
        /// <remarks>
        /// The private key is the caller's own: what is wrong with it is reported as it always was
        /// (<see cref="ArgumentException"/>, <see cref="NotSupportedException"/>). The ephemeral key comes out of a
        /// ciphertext, so it is hostile input: whatever is wrong with it (not DER, an empty or off-curve point, a
        /// low-order point, a key of another type or curve) is a <see cref="CryptographicException"/>, the same type
        /// a failed authentication tag gives.
        /// </remarks>
        public static byte[] Agree(byte[] recipientPrivateKeyDer, byte[]? ephemeralPublicKeyDer)
        {
            var privateKey = PrivateKeyFactory.CreateKey(recipientPrivateKeyDer);

            if (privateKey is not (ECPrivateKeyParameters or X25519PrivateKeyParameters))
            {
                throw new NotSupportedException(
                    $"Unsupported classical key type: {privateKey.GetType().Name}. Use an EC or X25519 key.");
            }

            if (ephemeralPublicKeyDer is null || ephemeralPublicKeyDer.Length == 0)
            {
                throw new CryptographicException("The classical encapsulation of the ciphertext is missing.");
            }

            try
            {
                // Before Bouncy Castle decodes the key: it decodes every type that it knows and checks each with
                // arithmetic, so a DSA or Diffie-Hellman key with numbers of 16 384 bits in this field cost 4 seconds
                // for each ciphertext (measured on 2027-01-02). The sender side of this class writes no other type than these.
                var type = AlgorithmOf(ephemeralPublicKeyDer);
                var fits = privateKey is ECPrivateKeyParameters ? EcKeyOids.Contains(type) : type == X25519Oid;

                if (!fits)
                {
                    throw new CryptographicException(
                        "The classical encapsulation of the ciphertext is a key of another type than the recipient's key.");
                }

                var ephemeralKey = PublicKeyFactory.CreateKey(ephemeralPublicKeyDer);

                return (privateKey, ephemeralKey) switch
                {
                    (ECPrivateKeyParameters ec, ECPublicKeyParameters pub) => AgreeEc(ec, pub),
                    (X25519PrivateKeyParameters x, X25519PublicKeyParameters pub) => AgreeX25519(x, pub),
                    _ => throw new CryptographicException(
                        "The classical encapsulation of the ciphertext is a key of another type than the recipient's key.")
                };
            }
            catch (Exception exception) when (exception is not (CryptographicException or OutOfMemoryException))
            {
                // every type, not a list: the decoder has more ways to refuse a key than a list would name (an unknown
                // algorithm is Bouncy Castle's SecurityUtilityException, a curve given as NULL is NotImplementedException)
                throw new CryptographicException("The classical encapsulation of the ciphertext is not a usable public key.", exception);
            }
        }

        /// <summary>The object identifier of the algorithm in a <c>SubjectPublicKeyInfo</c>; it reads no more than that.</summary>
        private static string AlgorithmOf(byte[] subjectPublicKeyInfo) =>
            new AsnReader(subjectPublicKeyInfo, AsnEncodingRules.BER).ReadSequence().ReadSequence().ReadObjectIdentifier();

        /// <summary>
        /// HKDF/KDF info that binds a derived key to the encapsulations it was agreed through:
        /// <paramref name="label"/> || SHA-256(len(classical) || classical || len(pqc) || pqc), lengths as 32-bit big-endian.
        /// Without it the classical half leaves room: the same shared secret comes out of a re-encoded ephemeral key,
        /// of the negated point (ECDH uses the x-coordinate only) and of an X25519 key with the unused top bit set,
        /// so one message would have several valid ciphertexts.
        /// </summary>
        public static byte[] BindingInfo(ReadOnlySpan<byte> label, byte[] classicalEncapsulation, byte[] pqcEncapsulation)
        {
            ArgumentNullException.ThrowIfNull(classicalEncapsulation);
            ArgumentNullException.ThrowIfNull(pqcEncapsulation);

            using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);

            Span<byte> length = stackalloc byte[sizeof(int)];

            BinaryPrimitives.WriteInt32BigEndian(length, classicalEncapsulation.Length);
            hash.AppendData(length);
            hash.AppendData(classicalEncapsulation);

            BinaryPrimitives.WriteInt32BigEndian(length, pqcEncapsulation.Length);
            hash.AppendData(length);
            hash.AppendData(pqcEncapsulation);

            var info = new byte[label.Length + SHA256.HashSizeInBytes];

            label.CopyTo(info);
            hash.GetHashAndReset(info.AsSpan(label.Length));

            return info;
        }

        /// <summary>
        /// ECDH. The shared secret is written into an array that the garbage collector never moves; the caller wipes it.
        /// The number it is made from stays inside Bouncy Castle until it is collected.
        /// </summary>
        internal static byte[] AgreeEc(ICipherParameters privateKey, ECPublicKeyParameters publicKey)
        {
            var agreement = new ECDHBasicAgreement();

            agreement.Init(privateKey);

            var z = agreement.CalculateAgreement(publicKey);
            var secret = SecretBytes.Allocate(agreement.GetFieldSize());

            try
            {
                // fixed-width encoding: a leading zero byte must not shrink the secret
                BigIntegers.AsUnsignedByteArray(z, secret, 0, secret.Length);
            }
            catch
            {
                CryptographicOperations.ZeroMemory(secret);

                throw;
            }

            return secret;
        }

        private static byte[] AgreeX25519(X25519PrivateKeyParameters privateKey, X25519PublicKeyParameters publicKey)
        {
            var agreement = new X25519Agreement();

            agreement.Init(privateKey);

            var secret = SecretBytes.Allocate(agreement.AgreementSize);

            try
            {
                agreement.CalculateAgreement(publicKey, secret, 0);
            }
            catch
            {
                CryptographicOperations.ZeroMemory(secret);

                throw;
            }

            return secret;
        }
    }
}
