using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Asn1.X9;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.X509;

namespace DevOnBike.Security.Tests.Pqc
{
    /// <summary>
    /// Other spellings of an ephemeral public key that give the SAME classical shared secret: what an attacker
    /// can do to the classical encapsulation of a ciphertext without knowing any key. Shared by
    /// <see cref="HostileKeyAndSignatureTests"/> and <see cref="HybridKeyBindingTests"/>.
    /// </summary>
    internal static class EphemeralKeyEncodings
    {
        /// <summary>
        /// The names <see cref="ReencodeEcKey"/> understands.
        /// </summary>
        public static readonly string[] EcEncodings = ["Compressed", "Hybrid", "ExplicitParameters", "IndefiniteLengthBer", "Negated"];

        /// <summary>
        /// The same SubjectPublicKeyInfo as an indefinite-length (BER) SEQUENCE: not DER, but the same key.
        /// </summary>
        public static byte[] ToIndefiniteLengthBer(byte[] spkiDer)
        {
            var spki = SubjectPublicKeyInfo.GetInstance(spkiDer);

            return new BerSequence(spki.Algorithm, spki.PublicKey).GetEncoded();
        }

        public static byte[] WithEcPoint(byte[] spkiDer, byte[] point)
        {
            return new SubjectPublicKeyInfo(SubjectPublicKeyInfo.GetInstance(spkiDer).Algorithm, point).GetDerEncoded();
        }

        /// <summary>
        /// Another encoding of the same public key - or, for "Negated", the point -Q,
        /// which has the same x coordinate and therefore the same ECDH secret.
        /// </summary>
        public static byte[] ReencodeEcKey(byte[] spkiDer, string encoding)
        {
            var key = (ECPublicKeyParameters)PublicKeyFactory.CreateKey(spkiDer);

            switch (encoding)
            {
                case "Compressed":
                    return WithEcPoint(spkiDer, key.Q.GetEncoded(true));
                case "Hybrid":
                    // X9.62 hybrid form: 0x06 or 0x07 (by the parity of Y), then X and Y
                    var hybrid = key.Q.GetEncoded(false);
                    hybrid[0] = (byte)(0x06 + (hybrid[^1] & 0x01));
                    return WithEcPoint(spkiDer, hybrid);
                case "ExplicitParameters":
                    // the curve spelled out (p, a, b, G, n, h) instead of named by its object identifier
                    var named = ECNamedCurveTable.GetByName("P-256");
                    var spelledOut = new ECDomainParameters(named.Curve, named.G, named.N, named.H, named.GetSeed());
                    return SubjectPublicKeyInfoFactory.CreateSubjectPublicKeyInfo(new ECPublicKeyParameters("EC", key.Q, spelledOut)).GetDerEncoded();
                case "IndefiniteLengthBer":
                    return ToIndefiniteLengthBer(spkiDer);
                case "Negated":
                    return WithEcPoint(spkiDer, key.Q.Negate().GetEncoded(false));
                default:
                    throw new ArgumentOutOfRangeException(nameof(encoding), encoding, null);
            }
        }

        /// <summary>
        /// The names <see cref="ReencodeX25519Key"/> understands.
        /// </summary>
        public static readonly string[] X25519Encodings = ["TopBitFlipped", "NullParameters", "IndefiniteLengthBer"];

        /// <summary>
        /// Another spelling of the same X25519 public key: the unused top bit flipped, a NULL where the algorithm has
        /// no parameters, or the indefinite-length form. Bouncy Castle reads each one as the same key.
        /// </summary>
        public static byte[] ReencodeX25519Key(byte[] spkiDer, string encoding)
        {
            switch (encoding)
            {
                case "TopBitFlipped":
                    return FlipX25519TopBit(spkiDer);
                case "NullParameters":
                    var spki = SubjectPublicKeyInfo.GetInstance(spkiDer);
                    return new SubjectPublicKeyInfo(new AlgorithmIdentifier(spki.Algorithm.Algorithm, DerNull.Instance), spki.PublicKey.GetBytes()).GetDerEncoded();
                case "IndefiniteLengthBer":
                    return ToIndefiniteLengthBer(spkiDer);
                default:
                    throw new ArgumentOutOfRangeException(nameof(encoding), encoding, null);
            }
        }

        /// <summary>
        /// Flips the top bit of the u coordinate (the last byte of the key). X25519 ignores that bit
        /// (RFC 7748 section 5), so the key agrees on the same secret.
        /// </summary>
        public static byte[] FlipX25519TopBit(byte[] spkiDer)
        {
            var flipped = (byte[])spkiDer.Clone();

            flipped[^1] ^= 0x80;

            return flipped;
        }
    }
}
