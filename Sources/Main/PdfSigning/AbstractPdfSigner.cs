using System.Globalization;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using DevOnBike.Heimdall.PdfSigning.Abstractions;

namespace DevOnBike.Heimdall.PdfSigning
{
    /// <summary>
    /// PDF side of signing, shared by every implementation: locates the catalog and the page of the signature (the
    /// first page, or <see cref="PdfSignatureAppearance.PageNumber"/> for a visible signature),
    /// appends an incremental update (signature dictionary, signature field widget, <c>/AcroForm</c>,
    /// new xref section and trailer), computes the byte ranges and embeds the signature.
    /// Subclasses only supply the detached CMS over the digest of the signed bytes, and read and extend that CMS
    /// when the signature is timestamped. <see cref="MicrosoftPdfSigner"/> and <see cref="BouncyCastlePdfSigner"/>
    /// write the same document except for the signature in <c>/Contents</c>.
    /// <para>
    /// Layout of the appended update: the existing objects that change (the catalog and the page, and the form
    /// dictionary and the <c>/Fields</c> and <c>/Annots</c> arrays where they are objects of their own), the
    /// signature object, the widget object, the appearance stream of a visible signature, then a cross-reference
    /// section and trailer in the form the document already uses (classic table or cross-reference stream).
    /// The original bytes are never changed.
    /// The signed content is everything except the <c>/Contents</c> hex string.
    /// The stream and path overloads never hold the document in memory: the original is copied to the output and hashed in
    /// 64 KB chunks and only the structures the update needs are read, so memory use does not grow with the file
    /// (documents are limited to 2 GB). A non-seekable input is first spooled to a temporary file.
    /// </para>
    /// </summary>
    public abstract class AbstractPdfSigner : IPdfSigner
    {
        private const string ByteRangePlaceholder = "[0 0000000000 0000000000 0000000000]";

        /// <summary>
        /// Produces a DER-encoded detached CMS <c>SignedData</c> whose <c>messageDigest</c> attribute is
        /// <paramref name="digest"/>: the digest, computed with <see cref="PdfSigningOptions.HashAlgorithm"/>, of the concatenated
        /// byte ranges (everything but the <c>/Contents</c> value). The signer must not need the content itself, which
        /// is what lets documents be signed without holding them in memory.
        /// The signed attributes must contain <c>signingCertificateV2</c> and no signing time.
        /// <para>
        /// When <see cref="PdfSigningOptions.PrivateKey"/> is set, the implementation must sign with that key. The
        /// certificate can then be without a private key, and one that it has must not be used.
        /// </para>
        /// </summary>
        protected abstract byte[] CreateDetachedSignature(byte[] digest, PdfSigningOptions options);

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
            ArgumentNullException.ThrowIfNull(pdf);

            var plan = Prepare(new PdfBytes(pdf), options);
            using var output = new MemoryStream(plan.TotalLength);

            WriteSigned(plan, output, options);

            return output.TryGetBuffer(out var buffer) && buffer.Offset == 0 && buffer.Count == buffer.Array!.Length
                ? buffer.Array
                : output.ToArray();
        }

        /// <inheritdoc />
        public async Task<byte[]> SignAsync(byte[] pdf, PdfSigningOptions options, CancellationToken cancellationToken = default)
        {
            ArgumentNullException.ThrowIfNull(pdf);

            var plan = Prepare(new PdfBytes(pdf), options);
            using var output = new MemoryStream(plan.TotalLength);

            await WriteSignedAsync(plan, output, options, cancellationToken).ConfigureAwait(false);

            return output.TryGetBuffer(out var buffer) && buffer.Offset == 0 && buffer.Count == buffer.Array!.Length
                ? buffer.Array
                : output.ToArray();
        }

        /// <summary>
        /// Everything about the signed document except the bytes of the original file and the signature value:
        /// the appended update (with the <c>/ByteRange</c> filled in and a zeroed <c>/Contents</c>) and where the
        /// signature goes. The signed bytes are the original file, an optional line feed, the update before
        /// <c>/Contents</c> and the update after it.
        /// </summary>
        private sealed record SigningPlan(PdfBytes Input, bool Newline, byte[] Tail, int ContentsOffset, int ContentsLength)
        {
            public int TotalLength => checked(Input.Length + (Newline ? 1 : 0) + Tail.Length);
        }

        private void WriteSigned(SigningPlan plan, Stream output, PdfSigningOptions options)
        {
            using var hash = IncrementalHash.CreateHash(options.HashAlgorithm);

            plan.Input.CopyTo(output, hash);

            var digest = HashAndWriteHead(plan, output, hash);
            var signature = CreateDetachedSignature(digest, options);

            if (options.TimestampClient is { } client)
            {
                var imprint = PdfSigningAttributes.Hash(options.HashAlgorithm, GetSignatureValue(signature));

                signature = AddSignatureTimestamp(signature, client.GetTimestampToken(imprint, options.HashAlgorithm));
            }

            WriteSignatureAndRest(plan, output, signature, options);
        }

        private async Task WriteSignedAsync(SigningPlan plan, Stream output, PdfSigningOptions options, CancellationToken cancellationToken)
        {
            using var hash = IncrementalHash.CreateHash(options.HashAlgorithm);

            await plan.Input.CopyToAsync(output, hash, cancellationToken).ConfigureAwait(false);

            var digest = HashAndWriteHead(plan, output, hash);
            var signature = CreateDetachedSignature(digest, options);

            if (options.TimestampClient is { } client)
            {
                var imprint = PdfSigningAttributes.Hash(options.HashAlgorithm, GetSignatureValue(signature));
                var token = await client.GetTimestampTokenAsync(imprint, options.HashAlgorithm, cancellationToken).ConfigureAwait(false);

                signature = AddSignatureTimestamp(signature, token);
            }

            WriteSignatureAndRest(plan, output, signature, options);
        }

        /// <summary>Writes the line feed and the update up to <c>/Contents</c>, completes the digest with the update after it.</summary>
        private static byte[] HashAndWriteHead(SigningPlan plan, Stream output, IncrementalHash hash)
        {
            if (plan.Newline)
            {
                output.WriteByte((byte)'\n');
                hash.AppendData("\n"u8);
            }

            output.Write(plan.Tail, 0, plan.ContentsOffset);
            hash.AppendData(plan.Tail, 0, plan.ContentsOffset);

            var after = plan.ContentsOffset + plan.ContentsLength;

            hash.AppendData(plan.Tail, after, plan.Tail.Length - after);

            return hash.GetHashAndReset();
        }

        private static void WriteSignatureAndRest(SigningPlan plan, Stream output, byte[] signature, PdfSigningOptions options)
        {
            if (signature.Length > options.SignatureSize)
            {
                throw new InvalidOperationException(
                    $"The signature ({signature.Length} bytes) does not fit the reserved {options.SignatureSize} bytes. Increase PdfSigningOptions.SignatureSize.");
            }

            // "<" + hex signature, zero padded + ">" : the same length as the placeholder it replaces
            var contents = Encoding.ASCII.GetBytes("<" + Convert.ToHexString(signature).PadRight(options.SignatureSize * 2, '0') + ">");

            output.Write(contents, 0, contents.Length);

            var after = plan.ContentsOffset + plan.ContentsLength;

            output.Write(plan.Tail, after, plan.Tail.Length - after);
        }

        /// <summary>Plans the update for the document in <paramref name="pdf"/> without touching or copying the document itself.</summary>
        private SigningPlan Prepare(PdfBytes pdf, PdfSigningOptions options)
        {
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
            var page = structure.FindPage(structure.ReadRef(root.Dictionary, "/Pages"), (appearance?.PageNumber ?? 1) - 1);

            var signatureNumber = structure.Size;
            var widgetNumber = structure.Size + 1;
            var nextNumber = structure.Size + 2;
            var appearanceNumber = appearance is null ? 0 : nextNumber++;
            var xrefNumber = nextNumber++; // used only when the update is written as an xref stream
            var trailerSize = appearance is null ? structure.Size + 2 : structure.Size + 3;
            var widgetReference = new PdfRef(widgetNumber, 0).ToString();

            var newline = pdf.Length == 0 || pdf[pdf.Length - 1] is not (10 or 13);
            var baseLength = pdf.Length + (newline ? 1 : 0);
            var update = new StringBuilder();
            var offsets = new SortedDictionary<int, (long Offset, int Generation)>();

            // 1. existing objects that change: the catalog (/AcroForm), the form dictionary and its /Fields array,
            //    the first page and its /Annots array. Each is emitted once, whichever edits it collects.
            var rewrites = new SortedDictionary<int, PdfObjectRewrite>();

            PdfObjectRewrite Rewrite(PdfRef reference, PdfBytes data, int start, int end)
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

            if (root.Dictionary.Find("/AcroForm") is not PdfEntry acroFormEntry)
            {
                fieldName = options.FieldName ?? "Signature1";

                catalog.Insert(root.Dictionary.End - 2, $" /AcroForm << /Fields [{widgetReference}] /SigFlags 3 >> ");
            }
            else
            {
                PdfDictionary acroForm;
                PdfObjectRewrite acroFormTarget;

                if (root.Dictionary.GetRef("/AcroForm") is PdfRef acroFormReference)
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

                if (acroForm.Find("/SigFlags") is not PdfEntry sigFlags)
                {
                    acroFormTarget.Insert(acroForm.End - 2, " /SigFlags 3 ");
                }
                else if (acroForm.GetInt("/SigFlags") is int flags)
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
                var rectangle = "[" + PdfAppearanceWriter.Number(appearance.X) + " " + PdfAppearanceWriter.Number(appearance.Y) + " "
                    + PdfAppearanceWriter.Number(appearance.X + appearance.Width) + " " + PdfAppearanceWriter.Number(appearance.Y + appearance.Height) + "]";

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

            // 6. fix the byte ranges: everything but the /Contents value is signed. All fields have a fixed width,
            //    so the ranges are known before anything is hashed or written.
            var tail = Encoding.Latin1.GetBytes(update.ToString());
            var totalLength = baseLength + tail.Length;
            var contentsOffset = contentsStart - baseLength;
            var signedBefore = contentsStart;
            var signedAfterStart = contentsStart + contentsPlaceholder.Length;
            var signedAfterLength = totalLength - signedAfterStart;

            var byteRange = FormattableString.Invariant($"{signedBefore:D10} {signedAfterStart:D10} {signedAfterLength:D10}");

            Encoding.ASCII.GetBytes(byteRange, 0, byteRange.Length, tail, byteRangePosition - baseLength + 3);

            return new SigningPlan(pdf, newline, tail, contentsOffset, contentsPlaceholder.Length);
        }

        /// <inheritdoc />
        public void Sign(Stream input, Stream output, PdfSigningOptions options)
        {
            ArgumentNullException.ThrowIfNull(input);
            ArgumentNullException.ThrowIfNull(output);
            ArgumentNullException.ThrowIfNull(options);

            if (ReferenceEquals(input, output))
            {
                throw new ArgumentException("The input and output streams must be different.", nameof(output));
            }

            using var source = OpenSource(input);

            WriteSigned(Prepare(source.Bytes, options), output, options);
        }

        /// <inheritdoc />
        public void Sign(string inputPath, string outputPath, PdfSigningOptions options)
        {
            ArgumentException.ThrowIfNullOrEmpty(inputPath);
            ArgumentException.ThrowIfNullOrEmpty(outputPath);
            ArgumentNullException.ThrowIfNull(options);

            var temporaryPath = GetTemporaryPath(outputPath);

            try
            {
                using (var input = new FileStream(inputPath, FileMode.Open, FileAccess.Read, FileShare.Read, 1, FileOptions.RandomAccess))
                using (var output = CreateOutputTemporary(temporaryPath, asynchronous: false))
                {
                    WriteSigned(Prepare(new PdfBytes(input, 0, input.Length), options), output, options);
                }

                CopyUnixMode(inputPath, temporaryPath);
                File.Move(temporaryPath, outputPath, overwrite: true);
            }
            catch
            {
                DeleteIfPossible(temporaryPath);

                throw;
            }
        }

        /// <inheritdoc />
        public async Task SignAsync(Stream input, Stream output, PdfSigningOptions options, CancellationToken cancellationToken = default)
        {
            ArgumentNullException.ThrowIfNull(input);
            ArgumentNullException.ThrowIfNull(output);
            ArgumentNullException.ThrowIfNull(options);

            if (ReferenceEquals(input, output))
            {
                throw new ArgumentException("The input and output streams must be different.", nameof(output));
            }

            using var source = await OpenSourceAsync(input, cancellationToken).ConfigureAwait(false);

            await WriteSignedAsync(Prepare(source.Bytes, options), output, options, cancellationToken).ConfigureAwait(false);
        }

        /// <inheritdoc />
        public async Task SignAsync(string inputPath, string outputPath, PdfSigningOptions options, CancellationToken cancellationToken = default)
        {
            ArgumentException.ThrowIfNullOrEmpty(inputPath);
            ArgumentException.ThrowIfNullOrEmpty(outputPath);
            ArgumentNullException.ThrowIfNull(options);

            var temporaryPath = GetTemporaryPath(outputPath);

            try
            {
                await using (var input = new FileStream(inputPath, FileMode.Open, FileAccess.Read, FileShare.Read, 1, FileOptions.RandomAccess | FileOptions.Asynchronous))
                await using (var output = CreateOutputTemporary(temporaryPath, asynchronous: true))
                {
                    await WriteSignedAsync(Prepare(new PdfBytes(input, 0, input.Length), options), output, options, cancellationToken).ConfigureAwait(false);
                }

                CopyUnixMode(inputPath, temporaryPath);
                File.Move(temporaryPath, outputPath, overwrite: true);
            }
            catch
            {
                DeleteIfPossible(temporaryPath);

                throw;
            }
        }

        /// <summary>
        /// A document read from a stream: used in place when the stream is seekable, otherwise first spooled to a
        /// temporary file (not to memory), so that a large document never has to fit in the managed heap.
        /// </summary>
        private sealed class SourceDocument : IDisposable
        {
            private readonly FileStream? _spool;

            public SourceDocument(PdfBytes bytes, FileStream? spool)
            {
                Bytes = bytes;
                _spool = spool;
            }

            public PdfBytes Bytes { get; }

            public void Dispose() => _spool?.Dispose();
        }

        private static SourceDocument OpenSource(Stream input)
        {
            if (input.CanSeek)
            {
                return new SourceDocument(new PdfBytes(input, input.Position, input.Length - input.Position), null);
            }

            var spool = CreateSpool();

            try
            {
                input.CopyTo(spool);
            }
            catch
            {
                spool.Dispose();

                throw;
            }

            return new SourceDocument(new PdfBytes(spool, 0, spool.Length), spool);
        }

        private static async Task<SourceDocument> OpenSourceAsync(Stream input, CancellationToken cancellationToken)
        {
            if (input.CanSeek)
            {
                return new SourceDocument(new PdfBytes(input, input.Position, input.Length - input.Position), null);
            }

            var spool = CreateSpool();

            try
            {
                await input.CopyToAsync(spool, cancellationToken).ConfigureAwait(false);
            }
            catch
            {
                await spool.DisposeAsync().ConfigureAwait(false);

                throw;
            }

            return new SourceDocument(new PdfBytes(spool, 0, spool.Length), spool);
        }

        /// <summary>The document in a temporary file: owner-only on Unix (the document may be confidential), removed on close.</summary>
        private static FileStream CreateSpool() =>
            CreateTemporaryFile(Path.Combine(Path.GetTempPath(), $"heimdall-pdf-{Guid.NewGuid():N}.tmp"), FileAccess.ReadWrite,
                FileOptions.DeleteOnClose | FileOptions.RandomAccess);

        private static FileStream CreateOutputTemporary(string path, bool asynchronous) =>
            CreateTemporaryFile(path, FileAccess.Write, FileOptions.SequentialScan | (asynchronous ? FileOptions.Asynchronous : FileOptions.None));

        private static FileStream CreateTemporaryFile(string path, FileAccess access, FileOptions fileOptions)
        {
            var options = new FileStreamOptions
            {
                Mode = FileMode.CreateNew,
                Access = access,
                Share = FileShare.None,
                BufferSize = 1,
                Options = fileOptions
            };

            if (!OperatingSystem.IsWindows())
            {
                options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
            }

            return new FileStream(path, options);
        }

        /// <summary>The signed file takes the permissions of the file it was made from (the temporary file starts owner-only).</summary>
        private static void CopyUnixMode(string fromPath, string toPath)
        {
            if (!OperatingSystem.IsWindows())
            {
                File.SetUnixFileMode(toPath, File.GetUnixFileMode(fromPath));
            }
        }

        /// <summary>
        /// Adds <paramref name="reference"/> to the array stored under <paramref name="key"/> of <paramref name="dictionary"/>:
        /// creates the entry when missing, appends inside a direct array, or rewrites the array object when it is indirect.
        /// </summary>
        private static void AppendReference(PdfStructure structure, PdfDictionary dictionary, string key, PdfObjectRewrite owner,
            string reference, Func<PdfRef, PdfBytes, int, int, PdfObjectRewrite> rewrite)
        {
            if (dictionary.Find(key) is not PdfEntry entry)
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

        private static string ChooseFieldName(string? requested, HashSet<string> existing)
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
            if (root.Dictionary.Find("/Perms") is not PdfEntry permsEntry)
            {
                return;
            }

            PdfDictionary perms;

            if (root.Dictionary.GetRef("/Perms") is PdfRef permsReference)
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

            if (structure.ReadDictionaryValue(perms, "/DocMDP") is not { } certification)
            {
                return;
            }

            // The certification signature lists its transform methods in /Reference; DocMDP level 1 (/P 1) allows no change at all.
            // /P defaults to 2 when absent.
            foreach (var reference in structure.ReadDictionaryArray(certification, "/Reference"))
            {
                if (reference.GetName("/TransformMethod") != "/DocMDP")
                {
                    continue;
                }

                var parameters = structure.ReadDictionaryValue(reference, "/TransformParams");

                if (parameters is not null && parameters.GetInt("/P") is int level && level == 1)
                {
                    throw new NotSupportedException("The document is certified (DocMDP level 1) and allows no changes, so it cannot be signed again.");
                }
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

        private static void DeleteIfPossible(string path)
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
