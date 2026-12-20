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

        /// <summary>
        /// Returns the DER value of the signature (the RSA/ECDSA bytes, the <c>SignerInfo.signature</c> octet string) of the
        /// single signer in <paramref name="cms"/>. An RFC 3161 timestamp stamps exactly these bytes.
        /// </summary>
        protected abstract byte[] GetSignatureValue(byte[] cms);

        /// <summary>
        /// Returns <paramref name="cms"/> with the RFC 3161 token <paramref name="timestampToken"/> (a DER <c>ContentInfo</c>)
        /// added as the unsigned attribute <c>id-aa-signatureTimeStampToken</c> of its signer. The signature itself must not change.
        /// </summary>
        protected abstract byte[] AddSignatureTimestamp(byte[] cms, byte[] timestampToken);

        /// <inheritdoc />
        public byte[] Sign(byte[] pdf, PdfSigningOptions options)
        {
            var prepared = Prepare(pdf, options);
            var signature = CreateDetachedSignature(prepared.Content, options);

            if (options.TimestampClient is { } client)
            {
                var imprint = PdfSigningAttributes.Hash(options.HashAlgorithm, GetSignatureValue(signature));

                signature = AddSignatureTimestamp(signature, client.GetTimestampToken(imprint, options.HashAlgorithm));
            }

            return Embed(prepared, signature, options);
        }

        /// <inheritdoc />
        public async Task<byte[]> SignAsync(byte[] pdf, PdfSigningOptions options, CancellationToken cancellationToken = default)
        {
            var prepared = Prepare(pdf, options);
            var signature = CreateDetachedSignature(prepared.Content, options);

            if (options.TimestampClient is { } client)
            {
                var imprint = PdfSigningAttributes.Hash(options.HashAlgorithm, GetSignatureValue(signature));
                var token = await client.GetTimestampTokenAsync(imprint, options.HashAlgorithm, cancellationToken).ConfigureAwait(false);

                signature = AddSignatureTimestamp(signature, token);
            }

            return Embed(prepared, signature, options);
        }

        private sealed record PreparedSignature(byte[] Output, byte[] Content, int HexStart);

        private static byte[] Embed(PreparedSignature prepared, byte[] signature, PdfSigningOptions options)
        {
            if (signature.Length > options.SignatureSize)
            {
                throw new InvalidOperationException(
                    $"The signature ({signature.Length} bytes) does not fit the reserved {options.SignatureSize} bytes. Increase PdfSigningOptions.SignatureSize.");
            }

            var hex = Convert.ToHexString(signature);

            Encoding.ASCII.GetBytes(hex, 0, hex.Length, prepared.Output, prepared.HexStart);

            return prepared.Output;
        }

        /// <summary>Builds the signed document with a zero-filled <c>/Contents</c> and returns it with the bytes to sign.</summary>
        private PreparedSignature Prepare(byte[] pdf, PdfSigningOptions options)
        {
            ArgumentNullException.ThrowIfNull(pdf);
            ArgumentNullException.ThrowIfNull(options);

            options.Validate();

            var structure = PdfStructure.Parse(pdf);
            var root = structure.ReadObject(structure.Root);

            if (!root.Dictionary.Contains("/Pages"))
            {
                throw new FormatException("Malformed PDF: the catalog has no /Pages.");
            }

            EnsureNotCertified(structure, root);

            var appearance = options.Appearance;
            var page = structure.FindPage(structure.ReadRef(root.Dictionary, "/Pages"), (appearance?.PageNumber ?? 1) - 1, out _);

            var signatureNumber = structure.Size;
            var widgetNumber = structure.Size + 1;
            var nextNumber = structure.Size + 2;
            var appearanceNumber = appearance is null ? 0 : nextNumber++;
            var xrefNumber = nextNumber++; // used only when the update is written as an xref stream
            var trailerSize = appearance is null ? structure.Size + 2 : structure.Size + 3;
            var widgetReference = new PdfRef(widgetNumber, 0).ToString();

            var baseLength = pdf.Length + (pdf[^1] is 10 or 13 ? 0 : 1);
            var update = new StringBuilder();
            var offsets = new SortedDictionary<int, (long Offset, int Generation)>();

            // 1. existing objects that change: the catalog (/AcroForm), the form dictionary and its /Fields array,
            //    the first page and its /Annots array. Each is emitted once, whichever edits it collects.
            var rewrites = new SortedDictionary<int, PdfObjectRewrite>();

            PdfObjectRewrite Rewrite(PdfRef reference, byte[] data, int start, int end)
            {
                if (!rewrites.TryGetValue(reference.Number, out var rewrite))
                {
                    rewrite = rewrites[reference.Number] = new PdfObjectRewrite(reference, data, start, end);
                }

                return rewrite;
            }

            PdfObjectRewrite RewriteDictionary(PdfObject obj) =>
                Rewrite(obj.Reference, obj.Dictionary.Data, obj.Dictionary.Start, obj.Dictionary.End);

            var catalog = RewriteDictionary(root);
            string fieldName;

            if (!root.Dictionary.TryGet("/AcroForm", out var acroFormEntry))
            {
                fieldName = options.FieldName ?? "Signature1";

                catalog.Insert(root.Dictionary.End - 2, $" /AcroForm << /Fields [{widgetReference}] /SigFlags 3 >> ");
            }
            else
            {
                PdfDictionary acroForm;
                PdfObjectRewrite acroFormTarget;

                if (root.Dictionary.TryGetRef("/AcroForm", out var acroFormReference))
                {
                    var acroFormObject = structure.ReadObject(acroFormReference);

                    acroForm = acroFormObject.Dictionary;
                    acroFormTarget = RewriteDictionary(acroFormObject);
                }
                else
                {
                    var scanner = new PdfScanner(root.Dictionary.Data, acroFormEntry.ValueStart);

                    if (!scanner.Peek("<<"))
                    {
                        throw new FormatException("Malformed PDF: /AcroForm is neither a dictionary nor a reference.");
                    }

                    acroForm = scanner.ReadDictionary();
                    acroFormTarget = catalog;
                }

                var existingNames = structure.ReadFieldNames(acroForm);

                fieldName = ChooseFieldName(options.FieldName, existingNames);

                AppendReference(structure, acroForm, "/Fields", acroFormTarget, widgetReference, Rewrite);

                if (!acroForm.TryGet("/SigFlags", out var sigFlags))
                {
                    acroFormTarget.Insert(acroForm.End - 2, " /SigFlags 3 ");
                }
                else if (acroForm.TryGetInt("/SigFlags", out var flags))
                {
                    if ((flags & 3) != 3)
                    {
                        acroFormTarget.Replace(sigFlags.ValueStart, sigFlags.ValueEnd, (flags | 3).ToString(CultureInfo.InvariantCulture));
                    }
                }
                else
                {
                    throw new NotSupportedException("The /SigFlags of the existing /AcroForm is not a plain integer.");
                }
            }

            AppendReference(structure, page.Dictionary, "/Annots", RewriteDictionary(page), widgetReference, Rewrite);

            foreach (var (number, rewrite) in rewrites)
            {
                offsets[number] = (baseLength + update.Length, rewrite.Reference.Generation);

                WriteObject(update, rewrite.Reference, rewrite.Render());
            }

            // 3. signature dictionary
            var signingTime = options.SigningTime ?? DateTimeOffset.UtcNow;
            var signerName = options.Name ?? options.Certificate.GetNameInfo(X509NameType.SimpleName, false);
            var contentsPlaceholder = "<" + new string('0', options.SignatureSize * 2) + ">";

            var signatureBody = new StringBuilder();

            signatureBody.Append("<< /Type /Sig /Filter /Adobe.PPKLite /SubFilter ")
                .Append(options.Format == PdfSignatureFormat.CadesDetached ? "/ETSI.CAdES.detached" : "/adbe.pkcs7.detached");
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

            // 4. signature field / widget (invisible unless an appearance is requested)
            offsets[widgetNumber] = (baseLength + update.Length, 0);

            if (appearance is null)
            {
                WriteObject(update, new PdfRef(widgetNumber, 0),
                    $"<< /Type /Annot /Subtype /Widget /FT /Sig /Rect [0 0 0 0] /F 132 /T {PdfString(fieldName)} " +
                    $"/V {signatureNumber} 0 R /P {page.Reference} >>");
            }
            else
            {
                var rectangle = FormattableString.Invariant(
                    $"[{Math.Round(appearance.X, 2)} {Math.Round(appearance.Y, 2)} {Math.Round(appearance.X + appearance.Width, 2)} {Math.Round(appearance.Y + appearance.Height, 2)}]");

                WriteObject(update, new PdfRef(widgetNumber, 0),
                    $"<< /Type /Annot /Subtype /Widget /FT /Sig /Rect {rectangle} /F 132 /T {PdfString(fieldName)} " +
                    $"/V {signatureNumber} 0 R /P {page.Reference} /AP << /N {appearanceNumber} 0 R >> >>");

                offsets[appearanceNumber] = (baseLength + update.Length, 0);

                var text = appearance.Text ?? PdfAppearanceWriter.DefaultText(signerName, signingTime, options.Reason, options.Location);

                WriteObject(update, new PdfRef(appearanceNumber, 0), PdfAppearanceWriter.Build(appearance, text));
            }

            // 5. cross-reference section + trailer, in the same form the document already uses
            var xrefOffset = baseLength + update.Length;

            if (structure.UsesXrefStream)
            {
                AppendXrefStream(update, structure, offsets, xrefNumber, trailerSize + 1, xrefOffset);
            }
            else
            {
                AppendClassicXref(update, structure, offsets, trailerSize, xrefOffset);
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

            return new PreparedSignature(output, content, hexStart);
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

            var signed = await SignAsync(buffer.ToArray(), options, cancellationToken).ConfigureAwait(false);

            await output.WriteAsync(signed, cancellationToken).ConfigureAwait(false);
        }

        /// <inheritdoc />
        public async Task SignAsync(string inputPath, string outputPath, PdfSigningOptions options, CancellationToken cancellationToken = default)
        {
            ArgumentException.ThrowIfNullOrEmpty(inputPath);
            ArgumentException.ThrowIfNullOrEmpty(outputPath);

            var data = await File.ReadAllBytesAsync(inputPath, cancellationToken).ConfigureAwait(false);
            var signed = await SignAsync(data, options, cancellationToken).ConfigureAwait(false);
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

        /// <summary>
        /// Adds <paramref name="reference"/> to the array stored under <paramref name="key"/> of <paramref name="dictionary"/>:
        /// creates the entry when missing, appends inside a direct array, or rewrites the array object when it is indirect.
        /// </summary>
        private static void AppendReference(PdfStructure structure, PdfDictionary dictionary, string key, PdfObjectRewrite owner,
            string reference, Func<PdfRef, byte[], int, int, PdfObjectRewrite> rewrite)
        {
            if (!dictionary.TryGet(key, out var entry))
            {
                owner.Insert(dictionary.End - 2, $" {key} [{reference}] ");
            }
            else if (dictionary.Data[entry.ValueStart] == (byte)'[')
            {
                owner.Insert(entry.ValueEnd - 1, $" {reference} ");
            }
            else
            {
                var array = structure.ReadArrayObject(structure.ReadRef(dictionary, key));

                rewrite(array.Reference, array.Data, array.Start, array.End).Insert(array.End - 1, $" {reference} ");
            }
        }

        private static string ChooseFieldName(string requested, HashSet<string> existing)
        {
            if (requested is not null)
            {
                if (existing.Contains(requested))
                {
                    throw new ArgumentException($"The document already has a form field named '{requested}'. Choose another PdfSigningOptions.FieldName.", nameof(requested));
                }

                return requested;
            }

            for (var i = 1; ; i++)
            {
                var candidate = "Signature" + i.ToString(CultureInfo.InvariantCulture);

                if (!existing.Contains(candidate))
                {
                    return candidate;
                }
            }
        }

        /// <summary>
        /// A document certified with DocMDP level 1 allows no changes at all, so adding a signature would
        /// invalidate the certification; refuse instead of producing a document viewers flag as tampered.
        /// </summary>
        private static void EnsureNotCertified(PdfStructure structure, PdfObject root)
        {
            if (!root.Dictionary.TryGet("/Perms", out var permsEntry))
            {
                return;
            }

            PdfDictionary perms;

            if (root.Dictionary.TryGetRef("/Perms", out var permsReference))
            {
                perms = structure.ReadObject(permsReference).Dictionary;
            }
            else
            {
                var scanner = new PdfScanner(root.Dictionary.Data, permsEntry.ValueStart);

                if (!scanner.Peek("<<"))
                {
                    return;
                }

                perms = scanner.ReadDictionary();
            }

            if (!perms.TryGetRef("/DocMDP", out var certification))
            {
                return;
            }

            var text = structure.ReadObject(certification).Dictionary.Text();
            var match = System.Text.RegularExpressions.Regex.Match(text,
                @"/TransformMethod\s*/DocMDP.*?/P\s+(\d)", System.Text.RegularExpressions.RegexOptions.Singleline);

            if (match.Success && match.Groups[1].Value == "1")
            {
                throw new NotSupportedException("The document is certified (DocMDP level 1) and allows no changes, so it cannot be signed again.");
            }
        }

        private static void AppendClassicXref(StringBuilder update, PdfStructure structure,
            SortedDictionary<int, (long Offset, int Generation)> offsets, int trailerSize, long xrefOffset)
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

            update.Append("trailer\n<< /Size ").Append(trailerSize).Append(" /Root ").Append(structure.Root);

            AppendTrailerEntries(update, structure);

            update.Append(" >>\nstartxref\n").Append(xrefOffset).Append("\n%%EOF\n");
        }

        /// <summary>
        /// Writes the update's cross-reference as an uncompressed xref stream (one row per object, including
        /// the stream itself). The binary rows are emitted as Latin-1 characters, one byte each.
        /// </summary>
        private static void AppendXrefStream(StringBuilder update, PdfStructure structure,
            SortedDictionary<int, (long Offset, int Generation)> offsets, int streamNumber, int size, long xrefOffset)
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

            update.Append(streamNumber).Append(" 0 obj\n<< /Type /XRef /Size ").Append(size)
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
