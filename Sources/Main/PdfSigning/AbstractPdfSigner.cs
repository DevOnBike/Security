using System.Globalization;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using DevOnBike.Heimdall.PdfSigning.Abstractions;

namespace DevOnBike.Heimdall.PdfSigning
{
    /// <summary>
    /// PDF side of signing, shared by every implementation: locates the catalog and first page,
    /// appends an incremental update (signature dictionary, signature field widget, <c>/AcroForm</c>,
    /// new xref section and trailer), computes the byte ranges and embeds the signature.
    /// Subclasses only supply the detached CMS (<c>adbe.pkcs7.detached</c>) over the signed bytes.
    /// <para>
    /// Layout of the appended update: modified catalog, modified first page, signature object,
    /// widget object, classic xref section, trailer. The original bytes are never changed.
    /// The signed content is everything except the <c>/Contents</c> hex string.
    /// The whole document is held in memory while signing.
    /// </para>
    /// </summary>
    public abstract class AbstractPdfSigner : IPdfSigner
    {
        private const string ByteRangePlaceholder = "[0 0000000000 0000000000 0000000000]";

        /// <summary>
        /// Produces a DER-encoded detached CMS <c>SignedData</c> over <paramref name="content"/>
        /// (the concatenated byte ranges) using the certificate and digest from <paramref name="options"/>.
        /// The signed attributes must contain <c>signingCertificateV2</c> and no signing time.
        /// </summary>
        protected abstract byte[] CreateDetachedSignature(byte[] content, PdfSigningOptions options);

        /// <inheritdoc />
        public byte[] Sign(byte[] pdf, PdfSigningOptions options)
        {
            ArgumentNullException.ThrowIfNull(pdf);
            ArgumentNullException.ThrowIfNull(options);

            options.Validate();

            var structure = PdfStructure.Parse(pdf);
            var root = structure.ReadObject(structure.Root);

            if (root.Dictionary.Contains("/AcroForm"))
            {
                throw new NotSupportedException("The document already has an /AcroForm (form fields or signatures); this is not supported yet.");
            }

            if (!root.Dictionary.Contains("/Pages"))
            {
                throw new FormatException("Malformed PDF: the catalog has no /Pages.");
            }

            var page = structure.FindFirstPage(structure.ReadRef(root.Dictionary, "/Pages"));

            var signatureNumber = structure.Size;
            var widgetNumber = structure.Size + 1;
            var widgetReference = new PdfRef(widgetNumber, 0).ToString();

            var baseLength = pdf.Length + (pdf[^1] is 10 or 13 ? 0 : 1);
            var update = new StringBuilder();
            var offsets = new SortedDictionary<int, (long Offset, int Generation)>();

            // 1. catalog with /AcroForm
            offsets[root.Reference.Number] = (baseLength + update.Length, root.Reference.Generation);

            WriteObject(update, root.Reference, EditDictionary(root.Dictionary,
                (root.Dictionary.End - 2, $" /AcroForm << /Fields [{widgetReference}] /SigFlags 3 >> ")));

            // 2. first page with the widget in /Annots
            int annotsPosition;
            string annotsText;

            if (!page.Dictionary.TryGet("/Annots", out var annots))
            {
                annotsPosition = page.Dictionary.End - 2;
                annotsText = $" /Annots [{widgetReference}] ";
            }
            else if (page.Dictionary.Data[annots.ValueStart] == (byte)'[')
            {
                annotsPosition = annots.ValueEnd - 1;
                annotsText = $" {widgetReference} ";
            }
            else
            {
                throw new NotSupportedException("The first page keeps /Annots as an indirect object; this is not supported yet.");
            }

            offsets[page.Reference.Number] = (baseLength + update.Length, page.Reference.Generation);

            WriteObject(update, page.Reference, EditDictionary(page.Dictionary, (annotsPosition, annotsText)));

            // 3. signature dictionary
            var signingTime = options.SigningTime ?? DateTimeOffset.UtcNow;
            var signerName = options.Name ?? options.Certificate.GetNameInfo(X509NameType.SimpleName, false);
            var contentsPlaceholder = "<" + new string('0', options.SignatureSize * 2) + ">";

            var signatureBody = new StringBuilder();

            signatureBody.Append("<< /Type /Sig /Filter /Adobe.PPKLite /SubFilter /adbe.pkcs7.detached");
            signatureBody.Append(" /ByteRange ").Append(ByteRangePlaceholder);
            signatureBody.Append(" /Contents ").Append(contentsPlaceholder);
            signatureBody.Append(" /M ").Append(PdfString(FormatDate(signingTime)));

            if (!string.IsNullOrEmpty(signerName))
            {
                signatureBody.Append(" /Name ").Append(PdfString(signerName));
            }

            if (!string.IsNullOrEmpty(options.Reason))
            {
                signatureBody.Append(" /Reason ").Append(PdfString(options.Reason));
            }

            if (!string.IsNullOrEmpty(options.Location))
            {
                signatureBody.Append(" /Location ").Append(PdfString(options.Location));
            }

            if (!string.IsNullOrEmpty(options.ContactInfo))
            {
                signatureBody.Append(" /ContactInfo ").Append(PdfString(options.ContactInfo));
            }

            signatureBody.Append(" >>");

            offsets[signatureNumber] = (baseLength + update.Length, 0);

            var signatureHeader = $"{signatureNumber} 0 obj\n";
            var bodyStart = baseLength + update.Length + signatureHeader.Length;
            var signatureText = signatureBody.ToString();

            var byteRangePosition = bodyStart + signatureText.IndexOf(ByteRangePlaceholder, StringComparison.Ordinal);
            var contentsStart = bodyStart + signatureText.IndexOf(contentsPlaceholder, StringComparison.Ordinal);

            update.Append(signatureHeader).Append(signatureText).Append("\nendobj\n");

            // 4. signature field / widget (invisible)
            offsets[widgetNumber] = (baseLength + update.Length, 0);

            WriteObject(update, new PdfRef(widgetNumber, 0),
                $"<< /Type /Annot /Subtype /Widget /FT /Sig /Rect [0 0 0 0] /F 132 /T {PdfString(options.FieldName)} " +
                $"/V {signatureNumber} 0 R /P {page.Reference} >>");

            // 5. cross-reference section + trailer, in the same form the document already uses
            var xrefOffset = baseLength + update.Length;

            if (structure.UsesXrefStream)
            {
                AppendXrefStream(update, structure, offsets, structure.Size + 2, xrefOffset);
            }
            else
            {
                AppendClassicXref(update, structure, offsets, xrefOffset);
            }

            // 6. assemble, compute byte ranges, sign, embed
            var tail = Encoding.Latin1.GetBytes(update.ToString());
            var output = new byte[baseLength + tail.Length];

            Buffer.BlockCopy(pdf, 0, output, 0, pdf.Length);

            if (baseLength != pdf.Length)
            {
                output[pdf.Length] = (byte)'\n';
            }

            Buffer.BlockCopy(tail, 0, output, baseLength, tail.Length);

            var hexStart = contentsStart + 1;
            var signedBefore = contentsStart;
            var signedAfterStart = contentsStart + contentsPlaceholder.Length;
            var signedAfterLength = output.Length - signedAfterStart;

            var byteRange = FormattableString.Invariant($"{signedBefore:D10} {signedAfterStart:D10} {signedAfterLength:D10}");

            Encoding.ASCII.GetBytes(byteRange, 0, byteRange.Length, output, byteRangePosition + 3);

            var content = new byte[signedBefore + signedAfterLength];

            Buffer.BlockCopy(output, 0, content, 0, signedBefore);
            Buffer.BlockCopy(output, signedAfterStart, content, signedBefore, signedAfterLength);

            var signature = CreateDetachedSignature(content, options);

            if (signature.Length > options.SignatureSize)
            {
                throw new InvalidOperationException(
                    $"The signature ({signature.Length} bytes) does not fit the reserved {options.SignatureSize} bytes. Increase PdfSigningOptions.SignatureSize.");
            }

            var hex = Convert.ToHexString(signature);

            Encoding.ASCII.GetBytes(hex, 0, hex.Length, output, hexStart);

            return output;
        }

        /// <inheritdoc />
        public void Sign(Stream input, Stream output, PdfSigningOptions options)
        {
            ArgumentNullException.ThrowIfNull(input);
            ArgumentNullException.ThrowIfNull(output);

            if (ReferenceEquals(input, output))
            {
                throw new ArgumentException("The input and output streams must be different.", nameof(output));
            }

            using var buffer = new MemoryStream();

            input.CopyTo(buffer);

            output.Write(Sign(buffer.ToArray(), options));
        }

        /// <inheritdoc />
        public void Sign(string inputPath, string outputPath, PdfSigningOptions options)
        {
            ArgumentException.ThrowIfNullOrEmpty(inputPath);
            ArgumentException.ThrowIfNullOrEmpty(outputPath);

            var signed = Sign(File.ReadAllBytes(inputPath), options);
            var temporaryPath = GetTemporaryPath(outputPath);

            try
            {
                File.WriteAllBytes(temporaryPath, signed);
                File.Move(temporaryPath, outputPath, overwrite: true);
            }
            catch
            {
                TryDelete(temporaryPath);

                throw;
            }
        }

        /// <inheritdoc />
        public async Task SignAsync(Stream input, Stream output, PdfSigningOptions options, CancellationToken cancellationToken = default)
        {
            ArgumentNullException.ThrowIfNull(input);
            ArgumentNullException.ThrowIfNull(output);

            if (ReferenceEquals(input, output))
            {
                throw new ArgumentException("The input and output streams must be different.", nameof(output));
            }

            using var buffer = new MemoryStream();

            await input.CopyToAsync(buffer, cancellationToken).ConfigureAwait(false);

            var signed = Sign(buffer.ToArray(), options);

            await output.WriteAsync(signed, cancellationToken).ConfigureAwait(false);
        }

        /// <inheritdoc />
        public async Task SignAsync(string inputPath, string outputPath, PdfSigningOptions options, CancellationToken cancellationToken = default)
        {
            ArgumentException.ThrowIfNullOrEmpty(inputPath);
            ArgumentException.ThrowIfNullOrEmpty(outputPath);

            var data = await File.ReadAllBytesAsync(inputPath, cancellationToken).ConfigureAwait(false);
            var signed = Sign(data, options);
            var temporaryPath = GetTemporaryPath(outputPath);

            try
            {
                await File.WriteAllBytesAsync(temporaryPath, signed, cancellationToken).ConfigureAwait(false);
                File.Move(temporaryPath, outputPath, overwrite: true);
            }
            catch
            {
                TryDelete(temporaryPath);

                throw;
            }
        }

        private static void AppendClassicXref(StringBuilder update, PdfStructure structure,
            SortedDictionary<int, (long Offset, int Generation)> offsets, long xrefOffset)
        {
            update.Append("xref\n");

            foreach (var (first, count) in Runs(offsets.Keys))
            {
                update.Append(first.ToString(CultureInfo.InvariantCulture)).Append(' ')
                    .Append(count.ToString(CultureInfo.InvariantCulture)).Append('\n');

                for (var number = first; number < first + count; number++)
                {
                    var (offset, generation) = offsets[number];

                    update.Append(offset.ToString("D10", CultureInfo.InvariantCulture)).Append(' ')
                        .Append(generation.ToString("D5", CultureInfo.InvariantCulture)).Append(" n \n");
                }
            }

            update.Append("trailer\n<< /Size ").Append(structure.Size + 2).Append(" /Root ").Append(structure.Root);

            AppendTrailerEntries(update, structure);

            update.Append(" >>\nstartxref\n").Append(xrefOffset).Append("\n%%EOF\n");
        }

        /// <summary>
        /// Writes the update's cross-reference as an uncompressed xref stream (one row per object, including
        /// the stream itself). The binary rows are emitted as Latin-1 characters, one byte each.
        /// </summary>
        private static void AppendXrefStream(StringBuilder update, PdfStructure structure,
            SortedDictionary<int, (long Offset, int Generation)> offsets, int streamNumber, long xrefOffset)
        {
            var entries = new SortedDictionary<int, (long Offset, int Generation)>(offsets)
            {
                [streamNumber] = (xrefOffset, 0)
            };

            var offsetWidth = xrefOffset > uint.MaxValue ? 8 : 4;
            var rows = new StringBuilder();

            foreach (var (_, (offset, generation)) in entries)
            {
                rows.Append((char)1);

                for (var shift = (offsetWidth - 1) * 8; shift >= 0; shift -= 8)
                {
                    rows.Append((char)((offset >> shift) & 0xFF));
                }

                rows.Append((char)((generation >> 8) & 0xFF)).Append((char)(generation & 0xFF));
            }

            var index = new StringBuilder();

            foreach (var (first, count) in Runs(entries.Keys))
            {
                index.Append(first).Append(' ').Append(count).Append(' ');
            }

            update.Append(streamNumber).Append(" 0 obj\n<< /Type /XRef /Size ").Append(structure.Size + 3)
                .Append(" /W [1 ").Append(offsetWidth).Append(" 2] /Index [").Append(index.ToString().TrimEnd())
                .Append("] /Root ").Append(structure.Root);

            AppendTrailerEntries(update, structure);

            update.Append(" /Length ").Append(rows.Length).Append(" >>\nstream\n").Append(rows).Append("\nendstream\nendobj\n")
                .Append("startxref\n").Append(xrefOffset).Append("\n%%EOF\n");
        }

        private static void AppendTrailerEntries(StringBuilder update, PdfStructure structure)
        {
            if (structure.Info is { } info)
            {
                update.Append(" /Info ").Append(info);
            }

            update.Append(" /Prev ").Append(structure.StartXref);

            if (structure.Id is not null)
            {
                update.Append(" /ID ").Append(structure.Id);
            }
        }

        /// <summary>Groups ascending object numbers into (first, count) runs of consecutive numbers.</summary>
        private static IEnumerable<(int First, int Count)> Runs(IEnumerable<int> numbers)
        {
            var list = numbers.ToList();

            for (var i = 0; i < list.Count;)
            {
                var end = i;

                while (end + 1 < list.Count && list[end + 1] == list[end] + 1)
                {
                    end++;
                }

                yield return (list[i], end - i + 1);

                i = end + 1;
            }
        }

        private static string GetTemporaryPath(string outputPath)
        {
            var fullPath = Path.GetFullPath(outputPath);

            return Path.Combine(Path.GetDirectoryName(fullPath)!, $".{Path.GetFileName(fullPath)}.{Guid.NewGuid():N}.tmp");
        }

        private static void TryDelete(string path)
        {
            try
            {
                File.Delete(path);
            }
            catch
            {
                // best effort: the original exception is more useful
            }
        }

        private static void WriteObject(StringBuilder builder, PdfRef reference, string dictionary)
        {
            builder.Append(reference.Number).Append(' ').Append(reference.Generation).Append(" obj\n")
                .Append(dictionary).Append("\nendobj\n");
        }

        /// <summary>
        /// Re-emits <paramref name="dictionary"/> with <paramref name="insertion"/> spliced in at an absolute file offset.
        /// </summary>
        private static string EditDictionary(PdfDictionary dictionary, (int Position, string Text) insertion)
        {
            return dictionary.Text().Insert(insertion.Position - dictionary.Start, insertion.Text);
        }

        private static string FormatDate(DateTimeOffset time)
        {
            return "D:" + time.UtcDateTime.ToString("yyyyMMddHHmmss", CultureInfo.InvariantCulture) + "+00'00'";
        }

        /// <summary>
        /// Encodes text as a PDF string: a literal string for printable ASCII, otherwise a UTF-16BE hex string with BOM.
        /// The result is always pure ASCII so character offsets equal byte offsets.
        /// </summary>
        internal static string PdfString(string value)
        {
            var ascii = true;

            foreach (var c in value)
            {
                if (c < 0x20 || c > 0x7E)
                {
                    ascii = false;

                    break;
                }
            }

            if (!ascii)
            {
                return "<FEFF" + Convert.ToHexString(Encoding.BigEndianUnicode.GetBytes(value)) + ">";
            }

            var builder = new StringBuilder(value.Length + 2).Append('(');

            foreach (var c in value)
            {
                if (c is '\\' or '(' or ')')
                {
                    builder.Append('\\');
                }

                builder.Append(c);
            }

            return builder.Append(')').ToString();
        }
    }
}
