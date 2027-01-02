using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Math;

namespace DevOnBike.Security.Tests
{
    /// <summary>
    /// Public keys (<c>SubjectPublicKeyInfo</c>) that no key generator makes: numbers of a chosen size that are random,
    /// not prime. They are written as structures only, so no library checks them here and making one costs nothing.
    /// The same arguments give the same key.
    /// </summary>
    internal static class HostileKeys
    {
        public const string RsaOid = "1.2.840.113549.1.1.1";
        public const string RsaPssOid = "1.2.840.113549.1.1.10";
        public const string DsaOid = "1.2.840.10040.4.1";
        public const string DiffieHellmanOid = "1.2.840.113549.1.3.1";
        public const string EcOid = "1.2.840.10045.2.1";

        /// <summary>An RSA key with a modulus of <paramref name="bits"/> bits and a public exponent of <paramref name="exponentBits"/> bits.</summary>
        public static byte[] Rsa(int bits, int exponentBits, string algorithm = RsaOid)
        {
            var random = new Random(2);

            return Encode(algorithm, DerNull.Instance, new DerSequence(new DerInteger(Number(bits, random)), new DerInteger(Number(exponentBits, random))));
        }

        /// <summary>A DSA key whose numbers <c>p</c>, <c>q</c>, <c>g</c> and <c>y</c> have these sizes (2 bits for the last two when not given).</summary>
        public static byte[] Dsa(int pBits, int qBits, int gBits = 2, int yBits = 2)
        {
            var random = new Random(1);
            var parameters = new DerSequence(new DerInteger(Number(pBits, random)), new DerInteger(Number(qBits, random)), new DerInteger(Number(gBits, random)));

            return Encode(DsaOid, parameters, new DerInteger(Number(yBits, random)));
        }

        /// <summary>A DSA key that states no parameters (they come from the certificate of the issuer then).</summary>
        public static byte[] DsaWithoutParameters() =>
            new SubjectPublicKeyInfo(new AlgorithmIdentifier(new DerObjectIdentifier(DsaOid)), new DerInteger(BigInteger.Three)).GetDerEncoded();

        /// <summary>A Diffie-Hellman key (PKCS #3) with a prime of <paramref name="bits"/> bits.</summary>
        public static byte[] DiffieHellman(int bits)
        {
            var random = new Random(3);

            return Encode(DiffieHellmanOid, new DerSequence(new DerInteger(Number(bits, random)), new DerInteger(BigInteger.Two)), new DerInteger(Number(bits - 1, random)));
        }

        /// <summary>
        /// An EC key that states the numbers of a curve of its own where a certificate names a curve. The numbers here are
        /// not a curve; a reader that looks at the form of the parameters first does not get to them.
        /// </summary>
        public static byte[] EcWithACurveOfItsOwn()
        {
            var random = new Random(4);
            var curve = new DerSequence(DerInteger.ValueOf(1), new DerSequence(new DerInteger(Number(521, random))), new DerInteger(Number(100_000, random)));

            return Encode(EcOid, curve, new DerOctetString(new byte[133]));
        }

        /// <summary>An EC key without parameters (the curve comes from the issuer then).</summary>
        public static byte[] EcWithoutParameters() =>
            new SubjectPublicKeyInfo(new AlgorithmIdentifier(new DerObjectIdentifier(EcOid)), new DerOctetString(new byte[65])).GetDerEncoded();

        /// <summary>The three parts of <paramref name="subjectPublicKeyInfo"/>: algorithm, encoded parameters (null when absent), key.</summary>
        public static (string Algorithm, byte[] Parameters, byte[] Key) Parts(byte[] subjectPublicKeyInfo)
        {
            var info = SubjectPublicKeyInfo.GetInstance(Asn1Object.FromByteArray(subjectPublicKeyInfo));

            return (info.Algorithm.Algorithm.Id, info.Algorithm.Parameters?.ToAsn1Object().GetEncoded(), info.PublicKey.GetOctets());
        }

        private static BigInteger Number(int bits, Random random) =>
            bits <= 2 ? BigInteger.ValueOf(bits == 2 ? 3 : 1) : new BigInteger(bits, random).SetBit(bits - 1).SetBit(0);

        private static byte[] Encode(string algorithm, Asn1Encodable parameters, Asn1Encodable key) =>
            new SubjectPublicKeyInfo(new AlgorithmIdentifier(new DerObjectIdentifier(algorithm), parameters), key).GetDerEncoded();
    }
}
