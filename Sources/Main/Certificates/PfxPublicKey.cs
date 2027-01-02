using System.Formats.Asn1;
using DevOnBike.Heimdall.Exceptions;

namespace DevOnBike.Heimdall.Certificates
{
    /// <summary>
    /// Reads the public part out of an unencrypted PKCS #8 private key, without an import: an import makes copies of the
    /// private key that nobody wipes.
    /// </summary>
    internal static class PfxPublicKey
    {
        /// <summary>
        /// The public key in the form that a certificate has it (the content of <c>subjectPublicKey</c>). Null when the encoding of
        /// this key has no public part.
        /// </summary>
        /// <param name="pkcs8">The private key. The caller wipes it; the result is public and holds no part of the secret.</param>
        public static byte[]? Read(ReadOnlyMemory<byte> pkcs8)
        {
            // OneAsymmetricKey ::= SEQUENCE { version, AlgorithmIdentifier, privateKey OCTET STRING, [0] attributes, [1] publicKey }
            var outer = new AsnReader(pkcs8, AsnEncodingRules.BER);
            var key = outer.ReadSequence();

            outer.ThrowIfNotEmpty();
            key.ReadInteger();

            var oid = key.ReadSequence().ReadObjectIdentifier();

            // a slice and not a copy: a private key in pieces is refused as damaged
            InvalidPfxException.ThrowIfDamaged(!key.TryReadPrimitiveOctetString(out var content));

            return oid switch
            {
                PfxOids.Rsa or PfxOids.RsaPss => ReadRsa(content),
                PfxOids.EllipticCurve => ReadEllipticCurve(content),
                _ => ReadStated(key)
            };
        }

        // RSAPrivateKey ::= SEQUENCE { version, modulus, publicExponent, ... }
        private static byte[] ReadRsa(ReadOnlyMemory<byte> content)
        {
            var key = new AsnReader(content, AsnEncodingRules.BER).ReadSequence();
            var writer = new AsnWriter(AsnEncodingRules.DER);

            key.ReadInteger();

            using (writer.PushSequence())
            {
                writer.WriteInteger(key.ReadIntegerBytes().Span);
                writer.WriteInteger(key.ReadIntegerBytes().Span);
            }

            return writer.Encode();
        }

        // ECPrivateKey ::= SEQUENCE { version, privateKey OCTET STRING, [0] parameters OPTIONAL, [1] publicKey BIT STRING OPTIONAL }
        private static byte[]? ReadEllipticCurve(ReadOnlyMemory<byte> content)
        {
            var publicTag = new Asn1Tag(TagClass.ContextSpecific, 1);
            var key = new AsnReader(content, AsnEncodingRules.BER).ReadSequence();

            key.ReadInteger();
            key.ReadEncodedValue(); // the secret number: a slice, not a copy

            while (key.HasData && !key.PeekTag().HasSameClassAndValue(publicTag))
            {
                key.ReadEncodedValue();
            }

            return key.HasData ? key.ReadSequence(publicTag).ReadBitString(out _) : null;
        }

        private static byte[]? ReadStated(AsnReader key)
        {
            var publicTag = new Asn1Tag(TagClass.ContextSpecific, 1);

            while (key.HasData && !key.PeekTag().HasSameClassAndValue(publicTag))
            {
                key.ReadEncodedValue();
            }

            return key.HasData ? key.ReadBitString(out _, publicTag) : null;
        }
    }
}
