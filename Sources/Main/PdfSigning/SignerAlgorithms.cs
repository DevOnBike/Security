using System.Formats.Asn1;

namespace DevOnBike.Heimdall.PdfSigning
{
    /// <summary>
    /// The digest algorithm and the signature algorithm that the signer of a CMS structure names.
    ///
    /// <para>Both names are outside of what the signature covers, so anybody can change them in a genuine signature. The two CMS
    /// libraries do not believe the same one: Bouncy Castle digests with the algorithm that the signature algorithm names
    /// (<c>sha1WithRSAEncryption</c>), and the platform with the one of the digest field. A signature over SHA-1 whose digest field
    /// says SHA-256 was valid for Bouncy Castle, and the policy for weak algorithms read the field. RFC 8933, section 3, requires
    /// one algorithm in both places. The check is made from the bytes before a library gets the structure, for a signature and for
    /// a time-stamp token, so both validators give the same answer.</para>
    /// </summary>
    internal static class SignerAlgorithms
    {
        private const string Sha1 = "1.3.14.3.2.26";
        private const string RsaPss = "1.2.840.113549.1.1.10";
        private const string Nist = "2.16.840.1.101.3.4.";
        private const string PlainEcdsa = "0.4.0.127.0.7.1.1.4.1.";
        private const string CardEcdsa = "0.4.0.127.0.7.2.2.2.2.";

        /// <summary>Each digest algorithm with the signature algorithms that name it. The signature algorithms are those that a library reads with a key that <see cref="PublicKeyBounds"/> lets through.</summary>
        private static readonly (string Digest, string[] Signatures)[] Families =
        [
            ("1.2.840.113549.2.2", ["1.2.840.113549.1.1.2"]),                                               // MD2
            ("1.2.840.113549.2.4", ["1.2.840.113549.1.1.3", "1.3.14.3.2.2", "1.3.14.3.2.4"]),               // MD4
            ("1.2.840.113549.2.5", ["1.2.840.113549.1.1.4", "1.3.14.3.2.3"]),                               // MD5
            (Sha1, ["1.2.840.113549.1.1.5", "1.3.14.3.2.29", "1.2.840.10040.4.3", "1.3.14.3.2.27", "1.2.840.10045.4.1", "1.3.36.3.3.2.1", PlainEcdsa + "1", CardEcdsa + "1"]),
            (Nist + "2.4", ["1.2.840.113549.1.1.14", "1.2.840.10045.4.3.1", Nist + "3.1", PlainEcdsa + "2", CardEcdsa + "2"]),          // SHA-224
            (PdfSigningAttributes.Sha256Oid, ["1.2.840.113549.1.1.11", "1.2.840.10045.4.3.2", Nist + "3.2", PlainEcdsa + "3", CardEcdsa + "3", "1.2.156.10197.1.503"]),
            (PdfSigningAttributes.Sha384Oid, ["1.2.840.113549.1.1.12", "1.2.840.10045.4.3.3", Nist + "3.3", PlainEcdsa + "4", CardEcdsa + "4"]),
            (PdfSigningAttributes.Sha512Oid, ["1.2.840.113549.1.1.13", "1.2.840.10045.4.3.4", Nist + "3.4", PlainEcdsa + "5", CardEcdsa + "5"]),
            (Nist + "2.5", ["1.2.840.113549.1.1.15"]),                                                      // SHA-512/224
            (Nist + "2.6", ["1.2.840.113549.1.1.16"]),                                                      // SHA-512/256
            (Nist + "2.7", [Nist + "3.5", Nist + "3.9", Nist + "3.13", PlainEcdsa + "8"]),                  // SHA3-224
            (Nist + "2.8", [Nist + "3.6", Nist + "3.10", Nist + "3.14", PlainEcdsa + "9"]),                 // SHA3-256
            (Nist + "2.9", [Nist + "3.7", Nist + "3.11", Nist + "3.15", PlainEcdsa + "10"]),                // SHA3-384
            (Nist + "2.10", [Nist + "3.8", Nist + "3.12", Nist + "3.16", PlainEcdsa + "11"]),               // SHA3-512
            (Nist + "2.11", ["1.3.6.1.5.5.7.6.30", "1.3.6.1.5.5.7.6.32"]),                                  // SHAKE128
            (Nist + "2.12", ["1.3.6.1.5.5.7.6.31", "1.3.6.1.5.5.7.6.33"]),                                  // SHAKE256
            ("1.3.36.3.2.1", ["1.3.36.3.3.1.2", "1.3.36.3.3.2.2", PlainEcdsa + "6"]),                       // RIPEMD-160
            ("1.3.36.3.2.2", ["1.3.36.3.3.1.3"]),                                                           // RIPEMD-128
            ("1.3.36.3.2.3", ["1.3.36.3.3.1.4"]),                                                           // RIPEMD-256
            ("1.2.156.10197.1.401", ["1.2.156.10197.1.501"])                                                // SM3
        ];

        private static readonly Dictionary<string, string> DigestOfSignature =
            Families.SelectMany(x => x.Signatures.Select(signature => (signature, x.Digest))).ToDictionary(x => x.signature, x => x.Digest, StringComparer.Ordinal);

        /// <summary>
        /// Signature algorithms that name no digest: RSA, EC and DSA under the name of the key, where the digest field decides, and
        /// Ed25519 and Ed448, which sign the message itself. ML-DSA and SLH-DSA belong to them too.
        /// </summary>
        private static readonly HashSet<string> WithoutDigest = new(StringComparer.Ordinal)
        {
            "1.2.840.113549.1.1.1", "2.5.8.1.1", "1.2.840.10045.2.1", "1.2.840.10040.4.1", "1.3.101.112", "1.3.101.113"
        };

        /// <summary>
        /// Digest algorithms that a library computes at more than 200 MB in a second (Bouncy Castle 2.7.0, measured on 2027-01-02).
        /// MD2 and GOST R 34.11-94 reach 14 MB, Whirlpool 48 MB, and the others were not measured.
        /// </summary>
        private static readonly HashSet<string> Fast = new(StringComparer.Ordinal)
        {
            Sha1, "1.2.840.113549.2.5", "1.3.36.3.2.1", "1.2.156.10197.1.401",
            PdfSigningAttributes.Sha256Oid, PdfSigningAttributes.Sha384Oid, PdfSigningAttributes.Sha512Oid,
            Nist + "2.4", Nist + "2.5", Nist + "2.6", Nist + "2.7", Nist + "2.8", Nist + "2.9", Nist + "2.10", Nist + "2.11", Nist + "2.12"
        };

        /// <summary>The reason why <paramref name="cms"/> goes to no CMS library; null when its signer names one digest algorithm only.</summary>
        /// <param name="cms">The encoded <c>ContentInfo</c>.</param>
        /// <param name="what">Start of the sentence, for example "The CMS signature".</param>
        public static string? Error(byte[] cms, string what)
        {
            try
            {
                var signer = EncodedSigner.Read(cms);
                var (digest, _) = ReadIdentifier(signer.DigestAlgorithm);
                var (signature, parameters) = ReadIdentifier(signer.SignatureAlgorithm);

                if (WithoutDigest.Contains(signature) || PublicKeyBounds.IsMlDsaOrSlhDsa(signature))
                {
                    return null;
                }

                var signed = signature == RsaPss ? PssDigest(parameters) : DigestOfSignature.GetValueOrDefault(signature);

                if (signed is null)
                {
                    return $"{what} names the signature algorithm {LibraryText.OneLine(signature)}, which is not verified.";
                }

                return signed == Canonical(digest)
                    ? null
                    : $"{what} names two digest algorithms: {LibraryText.OneLine(digest)} for the content and {LibraryText.OneLine(signed)} in its signature algorithm.";
            }
            catch (AsnContentException)
            {
                return $"{what} does not have exactly one signer that can be read.";
            }
        }

        /// <summary>Whether a library computes the digest algorithm <paramref name="oid"/> about as fast as it copies the content.</summary>
        public static bool IsFastDigest(string? oid) => oid is not null && Fast.Contains(Canonical(oid));

        /// <summary>The digest algorithm that <paramref name="oid"/> means: both libraries also read the name of a signature algorithm in the digest field.</summary>
        private static string Canonical(string oid) => DigestOfSignature.GetValueOrDefault(oid, oid);

        private static (string Oid, ReadOnlyMemory<byte> Parameters) ReadIdentifier(ReadOnlyMemory<byte> encoded)
        {
            var identifier = new AsnReader(encoded, AsnEncodingRules.BER).ReadSequence();
            var oid = identifier.ReadObjectIdentifier();

            return (oid, identifier.HasData ? identifier.ReadEncodedValue() : default);
        }

        /// <summary>
        /// The digest algorithm in the parameters of an RSASSA-PSS signature (RFC 4055, section 3.1). SHA-1 is its default, so it
        /// is the answer for parameters without that field too. Null when the fields are not in order.
        /// </summary>
        private static string? PssDigest(ReadOnlyMemory<byte> parameters)
        {
            if (parameters.IsEmpty || new AsnReader(parameters, AsnEncodingRules.BER).PeekTag().HasSameClassAndValue(Asn1Tag.Null))
            {
                return Sha1;
            }

            var fields = new AsnReader(parameters, AsnEncodingRules.BER).ReadSequence();
            var digest = Sha1;

            for (var next = 0; fields.HasData; next++)
            {
                var tag = fields.PeekTag();

                if (tag.TagClass != TagClass.ContextSpecific || tag.TagValue < next)
                {
                    return null; // a field twice, or before its place: two readers can take another one of them
                }

                next = tag.TagValue;

                var field = fields.ReadSequence(tag);

                if (next == 0)
                {
                    (digest, _) = ReadIdentifier(field.ReadEncodedValue());
                }
            }

            return Canonical(digest);
        }
    }
}
