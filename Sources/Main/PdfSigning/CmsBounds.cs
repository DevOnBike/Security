using System.Formats.Asn1;

namespace DevOnBike.Heimdall.PdfSigning
{
    /// <summary>
    /// What a CMS structure from outside must be before a CMS library decodes it. Both libraries make objects for each
    /// element of its lists (certificates, revocation data, signers, attributes), and an element can have two bytes: 10 MB
    /// of empty certificates in a document of 20 MB took 2.8 GB of memory (measured on 2027-01-02). It counts
    /// the elements of these lists, and the length of the structure.
    /// </summary>
    internal static class CmsBounds
    {
        /// <summary>The reason why <paramref name="cms"/> goes to no CMS library; null when it may, and then its cost is counted.</summary>
        /// <param name="cms">The encoded <c>ContentInfo</c>.</param>
        /// <param name="what">Start of the sentence, for example "The CMS signature".</param>
        /// <param name="budget">The budget of the document that holds the structure.</param>
        public static string? Error(byte[] cms, string what, PdfSignatureBudget budget)
        {
            if (cms.Length > PdfLimits.MaxCmsLength)
            {
                return FormattableString.Invariant($"{what} has {cms.Length} bytes (at most {PdfLimits.MaxCmsLength} are read).");
            }

            try
            {
                var parts = CountParts(cms);

                if (parts > PdfLimits.MaxCmsParts)
                {
                    return FormattableString.Invariant($"{what} has more than {PdfLimits.MaxCmsParts} parts (certificates, revocation data, signers and attributes).");
                }

                budget.Spend(PdfLimits.WorkPerCmsByte * cms.Length + PdfLimits.WorkPerCmsPart * parts);

                return null;
            }
            catch (AsnContentException)
            {
                return $"{what} is not a readable CMS structure.";
            }
        }

        private static int CountParts(byte[] cms)
        {
            // ContentInfo { contentType, [0] SignedData { version, digestAlgorithms, encapContentInfo, [0] certificates, [1] crls, signerInfos } }
            var contentInfo = new AsnReader(cms, AsnEncodingRules.BER).ReadSequence();

            contentInfo.ReadObjectIdentifier();

            var signedData = contentInfo.ReadSequence(new Asn1Tag(TagClass.ContextSpecific, 0, isConstructed: true)).ReadSequence();
            var parts = 0;

            while (signedData.HasData)
            {
                var tag = signedData.PeekTag();
                var list = signedData.ReadEncodedValue();

                if (!tag.IsConstructed)
                {
                    continue;
                }

                // the last SET holds the signers, and the lists of a signer are its attributes; counted for each SET, because
                // one that stands in the place of another is refused by the library and not here
                var isSet = tag.HasSameClassAndValue(Asn1Tag.SetOf);

                for (var elements = Content(list); elements.HasData && parts <= PdfLimits.MaxCmsParts; parts++)
                {
                    var element = elements.ReadEncodedValue();

                    if (isSet)
                    {
                        CountNested(element, levels: 4, ref parts);
                    }
                }
            }

            return parts;
        }

        /// <summary>Counts the elements of <paramref name="encoded"/>: a signer, its attribute lists, an attribute, its values.</summary>
        private static void CountNested(ReadOnlyMemory<byte> encoded, int levels, ref int parts)
        {
            var tag = Asn1Tag.Decode(encoded.Span, out _);

            if (levels == 0 || !tag.IsConstructed)
            {
                return;
            }

            for (var elements = Content(encoded); elements.HasData && parts <= PdfLimits.MaxCmsParts; parts++)
            {
                CountNested(elements.ReadEncodedValue(), levels - 1, ref parts);
            }
        }

        private static AsnReader Content(ReadOnlyMemory<byte> encoded)
        {
            AsnDecoder.ReadEncodedValue(encoded.Span, AsnEncodingRules.BER, out var offset, out var length, out _);

            return new AsnReader(encoded.Slice(offset, length), AsnEncodingRules.BER);
        }
    }
}
