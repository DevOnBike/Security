using System.Formats.Asn1;

namespace DevOnBike.Heimdall.PdfSigning
{
    /// <summary>The one signer of a CMS structure, as its parts are encoded there.</summary>
    /// <param name="DataVersion">The version of the signed data.</param>
    /// <param name="Version">The version of the signer.</param>
    /// <param name="Identifier">Which certificate is the one of the signer.</param>
    /// <param name="DigestAlgorithm">The digest algorithm with its parameters.</param>
    /// <param name="Attributes">The signed attributes in the order of the structure: the type and the encoded values of each. Empty when the signature has none.</param>
    /// <param name="SignatureAlgorithm">The signature algorithm with its parameters.</param>
    /// <param name="Signature">The signature value.</param>
    internal sealed record EncodedSigner(
        ReadOnlyMemory<byte> DataVersion, ReadOnlyMemory<byte> Version, ReadOnlyMemory<byte> Identifier, ReadOnlyMemory<byte> DigestAlgorithm,
        IReadOnlyList<(string Type, List<ReadOnlyMemory<byte>> Values)> Attributes, ReadOnlyMemory<byte> SignatureAlgorithm, ReadOnlyMemory<byte> Signature)
    {
        private static readonly Asn1Tag Tag0 = new(TagClass.ContextSpecific, 0, isConstructed: true);

        /// <summary>Reads the signer. Raises <see cref="AsnContentException"/> when there is not exactly one, or when anything follows the signers.</summary>
        public static EncodedSigner Read(byte[] cms)
        {
            var contentInfo = new AsnReader(cms, AsnEncodingRules.BER).ReadSequence();

            contentInfo.ReadObjectIdentifier();

            var signedData = contentInfo.ReadSequence(Tag0).ReadSequence();
            var dataVersion = signedData.ReadEncodedValue();

            signedData.ReadSetOf();    // the digest algorithms
            signedData.ReadSequence(); // the content, which is not here

            while (signedData.PeekTag().TagClass == TagClass.ContextSpecific)
            {
                signedData.ReadEncodedValue(); // certificates, revocation data
            }

            var signers = signedData.ReadSetOf();
            var signer = signers.ReadSequence();

            signers.ThrowIfNotEmpty();
            signedData.ThrowIfNotEmpty(); // a second list of signers: a library can read that one

            return new EncodedSigner(dataVersion, signer.ReadEncodedValue(), signer.ReadEncodedValue(), signer.ReadEncodedValue(),
                signer.PeekTag().HasSameClassAndValue(Tag0) ? ReadAttributes(signer.ReadSetOf(skipSortOrderValidation: true, Tag0)) : [],
                signer.ReadEncodedValue(), signer.ReadEncodedValue());
        }

        private static List<(string Type, List<ReadOnlyMemory<byte>> Values)> ReadAttributes(AsnReader list)
        {
            var attributes = new List<(string, List<ReadOnlyMemory<byte>>)>();

            while (list.HasData)
            {
                var attribute = list.ReadSequence();
                var type = attribute.ReadObjectIdentifier();
                var set = attribute.ReadSetOf();
                var values = new List<ReadOnlyMemory<byte>>();

                while (set.HasData)
                {
                    values.Add(set.ReadEncodedValue());
                }

                attribute.ThrowIfNotEmpty();
                attributes.Add((type, values));
            }

            return attributes;
        }
    }
}
