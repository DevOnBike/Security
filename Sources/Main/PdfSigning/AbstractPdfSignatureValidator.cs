using System.Formats.Asn1;
using System.Globalization;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.RegularExpressions;
using DevOnBike.Heimdall.PdfSigning.Abstractions;

namespace DevOnBike.Heimdall.PdfSigning
{
    /// <summary>
    /// PDF side of verification, shared by every implementation: finds the signature fields through
    /// <c>/AcroForm</c>, validates the <c>/ByteRange</c> and extracts the CMS from <c>/Contents</c>, checks the
    /// signer binding and the certificate chains. Subclasses only verify the detached CMS signature and the
    /// RFC 3161 timestamp token it may carry.
    /// </summary>
    public abstract partial class AbstractPdfSignatureValidator : IPdfSignatureValidator
    {
        private const string SigningCertificateV1Oid = "1.2.840.113549.1.9.16.2.12";
        private const string SigningCertificateV2Oid = PdfSigningAttributes.SigningCertificateV2Oid;

        /// <summary>id-aa-signatureTimeStampToken: the unsigned attribute that carries the RFC 3161 token.</summary>
        internal const string SignatureTimeStampOid = "1.2.840.113549.1.9.16.2.14";

        /// <summary>The CMS content type <c>id-data</c>, the only one that the signature of a document has.</summary>
        internal const string DataContentTypeOid = "1.2.840.113549.1.7.1";
        internal const string SignedDataContentTypeOid = "1.2.840.113549.1.7.2";

        /// <summary>The CMS attribute <c>content-type</c>.</summary>
        private protected const string ContentTypeAttributeOid = "1.2.840.113549.1.9.3";

        private static readonly string[] SupportedSubFilters = ["/adbe.pkcs7.detached", "/ETSI.CAdES.detached"];

        /// <summary>
        /// The digest algorithms a signature may name unless <see cref="PdfValidationOptions.AllowWeakAlgorithms"/> is on:
        /// SHA-256, SHA-384, SHA-512, SHA3-256, SHA3-384, SHA3-512.
        /// </summary>
        private static readonly string[] AcceptedDigests =
        [
            PdfSigningAttributes.Sha256Oid, PdfSigningAttributes.Sha384Oid, PdfSigningAttributes.Sha512Oid,
            "2.16.840.1.101.3.4.2.8", "2.16.840.1.101.3.4.2.9", "2.16.840.1.101.3.4.2.10"
        ];

        /// <summary>
        /// Validates the detached CMS <paramref name="cms"/> over <paramref name="content"/> against the signer's
        /// own embedded certificate (no chain building) and reports its attributes and timestamp.
        /// Must not throw for a merely invalid signature; report it through <see cref="CmsCheck.SignatureValid"/>.
        /// </summary>
        private protected abstract CmsCheck CheckDetachedSignature(byte[] content, byte[] cms);

        /// <inheritdoc />
        public IReadOnlyList<PdfSignatureInfo> Validate(byte[] pdf, PdfValidationOptions? options = null)
        {
            ArgumentNullException.ThrowIfNull(pdf);

            options ??= new PdfValidationOptions();

            CheckLength(pdf.LongLength, MaxLength(options));

            try
            {
                return ValidateDocument(pdf, options);
            }
            catch (Exception exception) when (exception is IndexOutOfRangeException or OverflowException or InvalidCastException
                                                  or KeyNotFoundException or InvalidDataException or ArgumentOutOfRangeException
                                                  or IOException or InvalidOperationException)
            {
                // the file is the untrusted party: whatever arithmetic or lookup it broke, the document is malformed
                throw new FormatException("Malformed PDF: the document structure could not be read.", exception);
            }
        }

        private IReadOnlyList<PdfSignatureInfo> ValidateDocument(byte[] pdf, PdfValidationOptions options)
        {
            var structure = PdfStructure.Parse(pdf);
            var root = structure.ReadObject(structure.Root).Dictionary;
            var acroForm = structure.ReadDictionaryValue(root, "/AcroForm");

            if (acroForm is null)
            {
                return [];
            }

            var signatures = structure.ReadSignatures(acroForm);

            if (signatures.Count > PdfLimits.MaxSignatures)
            {
                throw new FormatException($"Malformed PDF: more than {PdfLimits.MaxSignatures} signatures.");
            }

            var results = signatures.Select(s => ValidateOne(pdf, s.FieldName, s.Signature, options)).ToList();

            return ApplyDocumentPolicy(results, options);
        }

        /// <summary>
        /// Content after the last signature is unsigned, so nothing vouches for it: a signature that is otherwise fine is then
        /// reported invalid (the incremental-save attack appends a revision that rewrites the visible page).
        /// </summary>
        private static List<PdfSignatureInfo> ApplyDocumentPolicy(List<PdfSignatureInfo> results, PdfValidationOptions options)
        {
            // a signature only vouches for the tail when it is itself acceptable (chain, algorithms, purpose), not merely genuine:
            // otherwise an attacker could append a revision and sign it with a throwaway certificate
            var tailSigned = options.AllowDataAfterLastSignature || results.Any(r => r.IsValid && r.CoversWholeDocument);

            for (var i = 0; i < results.Count; i++)
            {
                var info = results[i];

                if (!info.IsValid)
                {
                    continue;
                }

                string? error = null;

                if (!tailSigned)
                {
                    error = "The document contains data after the last signature, which no signature covers.";
                }
                else if (options.RequireWholeDocumentCoverage && !info.CoversWholeDocument)
                {
                    error = "The document was extended after this signature (RequireWholeDocumentCoverage is on).";
                }

                if (error is not null)
                {
                    results[i] = Clone(info, [.. info.Errors, error], isValid: false);
                }
            }

            return results;
        }

        /// <inheritdoc />
        public IReadOnlyList<PdfSignatureInfo> Validate(Stream input, PdfValidationOptions? options = null)
        {
            ArgumentNullException.ThrowIfNull(input);

            options ??= new PdfValidationOptions();

            return Validate(ReadBounded(input, MaxLength(options)), options);
        }

        /// <inheritdoc />
        public IReadOnlyList<PdfSignatureInfo> Validate(string path, PdfValidationOptions? options = null)
        {
            ArgumentException.ThrowIfNullOrEmpty(path);

            options ??= new PdfValidationOptions();

            var maxLength = MaxLength(options);

            // read through the bounded copy and not File.ReadAllBytes: the file may grow between a length check and the read
            using var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read, bufferSize: 1, FileOptions.SequentialScan);

            return Validate(ReadBounded(file, maxLength), options);
        }

        private static long MaxLength(PdfValidationOptions options)
        {
            if (options.MaxDocumentLength < 1)
            {
                throw new ArgumentOutOfRangeException(nameof(options), options.MaxDocumentLength,
                    $"{nameof(PdfValidationOptions.MaxDocumentLength)} must be at least 1.");
            }

            // a document is held in one array, so a larger limit cannot be honoured: treat it as "as much as an array holds"
            return Math.Min(options.MaxDocumentLength, Array.MaxLength);
        }

        private static void CheckLength(long length, long maxLength)
        {
            if (length > maxLength)
            {
                throw new FormatException(
                    $"The PDF is larger than {nameof(PdfValidationOptions)}.{nameof(PdfValidationOptions.MaxDocumentLength)} ({maxLength} bytes).");
            }
        }

        /// <summary>
        /// Reads <paramref name="input"/> to its end, but never more than <paramref name="maxLength"/> bytes plus one buffer.
        /// The stream is the untrusted party: the length it claims is only a hint for the first allocation (itself capped by
        /// the limit), and the loop is what enforces the limit. A stream that tells its length honestly costs one array of
        /// that size; one that does not costs the usual growth of a <see cref="MemoryStream"/> on top.
        /// </summary>
        private static byte[] ReadBounded(Stream input, long maxLength)
        {
            var claimed = ClaimedLength(input);

            // cheap early answer for the honest case
            CheckLength(claimed, maxLength);

            using var buffer = new MemoryStream((int)claimed);

            var chunk = new byte[81920];
            int read;

            while ((read = input.Read(chunk, 0, chunk.Length)) > 0)
            {
                CheckLength(buffer.Length + read, maxLength);

                buffer.Write(chunk, 0, read);
            }

            // the stream gave exactly what it claimed: the buffer is the document, no second copy
            return buffer.Length == buffer.Capacity && buffer.Length > 0 ? buffer.GetBuffer() : buffer.ToArray();
        }

        private static long ClaimedLength(Stream input)
        {
            if (!input.CanSeek)
            {
                return 0;
            }

            try
            {
                return Math.Max(0, input.Length - input.Position);
            }
            catch (NotSupportedException)
            {
                // says it can seek and cannot: read it like a stream that does not tell its length
                return 0;
            }
        }

        private PdfSignatureInfo ValidateOne(byte[] pdf, string fieldName, PdfDictionary signature, PdfValidationOptions options)
        {
            var errors = new List<string>();
            var subFilter = signature.GetName("/SubFilter");

            var info = new PdfSignatureInfo
            {
                FieldName = fieldName,
                SubFilter = subFilter,
                SignerName = ReadString(signature, "/Name"),
                Reason = ReadString(signature, "/Reason"),
                Location = ReadString(signature, "/Location"),
                ClaimedSigningTime = ParseDate(ReadString(signature, "/M"))
            };

            var range = signature.GetIntArray("/ByteRange");

            if (range is not { Length: 4 }
                || range[0] != 0 || range[1] <= 0 || range[2] <= range[1] || range[3] < 0
                || (long)range[2] + range[3] > pdf.Length
                || pdf[range[1]] != (byte)'<' || pdf[range[2] - 1] != (byte)'>')
            {
                return Finish(info, errors, "The /ByteRange is missing or does not describe the /Contents gap of this file.", integrity: false);
            }

            var signedLength = (long)range[2] + range[3];
            var coversWhole = pdf.AsSpan((int)signedLength).IndexOfAnyExcept("\r\n \t\0"u8) < 0;

            info = Copy(info, signedLength: signedLength, coversWhole: coversWhole);

            if (!SupportedSubFilters.Contains(subFilter))
            {
                return Finish(info, errors, $"The signature format '{LibraryText.OneLine(subFilter)}' is not supported (only adbe.pkcs7.detached and ETSI.CAdES.detached).", integrity: false);
            }

            byte[] cms;

            try
            {
                var padded = Convert.FromHexString(System.Text.Encoding.ASCII.GetString(pdf, range[1] + 1, range[2] - range[1] - 2));

                AsnDecoder.ReadEncodedValue(padded, AsnEncodingRules.BER, out _, out _, out var length);

                // The reserved space after the CMS is zero padding. Anything else is data smuggled into the signed
                // document (it is not covered by the signature) and would let one signature stand for many files.
                if (padded.AsSpan(length).IndexOfAnyExcept((byte)0) >= 0)
                {
                    return Finish(info, errors, "The /Contents value has data other than zero padding after the CMS structure.", integrity: false);
                }

                cms = padded[..length];
            }
            catch (Exception exception) when (exception is FormatException or AsnContentException or ArgumentException)
            {
                return Finish(info, errors, "The /Contents value is not a valid hexadecimal CMS structure.", integrity: false);
            }

            var content = new byte[range[1] + range[3]];

            Buffer.BlockCopy(pdf, 0, content, 0, range[1]);
            Buffer.BlockCopy(pdf, range[2], content, range[1], range[3]);

            CmsCheck check;

            try
            {
                check = CheckDetachedSignature(content, cms);
            }
            catch (Exception exception) when (exception is not OutOfMemoryException)
            {
                // a parser of untrusted input: whatever the underlying library throws means "not a valid signature"
                return Finish(info, errors, $"The CMS signature could not be processed: {LibraryText.Of(exception)}", integrity: false);
            }

            info = Copy(info, certificate: check.Signer);

            var integrity = check.SignatureValid;

            if (!integrity)
            {
                errors.Add(check.Error ?? "The signature does not match the signed bytes.");
            }
            else if (SigningCertificateError(check, subFilter) is { } bindingError)
            {
                integrity = false;
                errors.Add(bindingError);
            }
            else if (ContentTypeError(check, cms) is { } contentTypeError)
            {
                integrity = false;
                errors.Add(contentTypeError);
            }

            if (integrity)
            {
                // the signature is genuine; these decide whether it is also worth anything
                try
                {
                    if (!options.AllowWeakAlgorithms && WeakAlgorithm(check) is { } weak)
                    {
                        errors.Add(weak);
                    }

                    if (!options.AllowAnyCertificatePurpose && check.Signer is not null && PurposeError(check.Signer) is { } purpose)
                    {
                        errors.Add(purpose);
                    }
                }
                catch (CryptographicException exception)
                {
                    // a malformed certificate extension or key: fail closed, and the same way for both validators
                    errors.Add($"The signer certificate could not be evaluated: {LibraryText.Of(exception)}");
                }
            }

            PdfTimestampInfo? timestamp = null;

            if (check.Timestamp is { } stamp)
            {
                // The authority is checked at the time of verification, never at the time its own token claims. A token
                // proves a time only while its authority is trusted now: otherwise whoever holds the key of an expired
                // authority (or of an expired issuer, who can make one) writes any past time into a token, and with it
                // makes an expired signer certificate valid again.
                var now = options.VerificationTime ?? DateTimeOffset.UtcNow;
                var stampChain = options.ValidateCertificateChain && stamp.Valid && stamp.Certificate is not null
                    ? BuildChain(stamp.Certificate, stamp.Certificates, now, TimestampAnchors(options), options)
                    : (Valid: (bool?)null, Errors: new List<string>());

                // The token moves the time at which the signer is checked, so it is held to the same policy as the
                // signature, and both validators apply it here: the two CMS libraries do not agree on these points.
                var stampError = stamp.Valid ? TimestampPolicyError(stamp, now, options) : stamp.Error ?? "unknown reason";

                timestamp = new PdfTimestampInfo
                {
                    Time = stamp.Time,
                    IsValid = stampError is null && stampChain.Valid != false,
                    Certificate = stamp.Certificate,
                    CertificateChainValid = stampChain.Valid,
                    Error = stampError ?? stampChain.Errors.FirstOrDefault()
                };

                if (!timestamp.IsValid)
                {
                    errors.Add($"The signature timestamp is invalid: {timestamp.Error ?? "unknown reason"}");
                }
            }

            bool? chainValid = null;

            if (options.ValidateCertificateChain)
            {
                if (check.Signer is null)
                {
                    chainValid = false;
                    errors.Add("The signature does not embed the signer certificate, so its chain cannot be checked.");
                }
                else
                {
                    var time = options.VerificationTime ?? (timestamp is { IsValid: true } ? timestamp.Time : DateTimeOffset.UtcNow);
                    var chain = BuildChain(check.Signer, check.Certificates, time, options.TrustedCertificates, options);

                    chainValid = chain.Valid;
                    errors.AddRange(chain.Errors.Select(e => $"Certificate chain: {e}"));
                }
            }

            info = Copy(info, timestamp: timestamp, chainValid: chainValid);

            return Finish(info, errors, null, integrity);
        }

        private static PdfSignatureInfo Finish(PdfSignatureInfo info, List<string> errors, string? error, bool integrity)
        {
            if (error is not null)
            {
                errors.Add(error);
            }

            return new PdfSignatureInfo
            {
                FieldName = info.FieldName,
                SubFilter = info.SubFilter,
                SignerName = info.SignerName,
                Reason = info.Reason,
                Location = info.Location,
                ClaimedSigningTime = info.ClaimedSigningTime,
                SignerCertificate = info.SignerCertificate,
                SignedLength = info.SignedLength,
                CoversWholeDocument = info.CoversWholeDocument,
                CertificateChainValid = info.CertificateChainValid,
                Timestamp = info.Timestamp,
                IntegrityValid = integrity,
                Errors = errors,
                IsValid = integrity && errors.Count == 0
            };
        }

        private static PdfSignatureInfo Clone(PdfSignatureInfo info, IReadOnlyList<string> errors, bool isValid)
        {
            return new PdfSignatureInfo
            {
                FieldName = info.FieldName,
                SubFilter = info.SubFilter,
                SignerName = info.SignerName,
                Reason = info.Reason,
                Location = info.Location,
                ClaimedSigningTime = info.ClaimedSigningTime,
                SignerCertificate = info.SignerCertificate,
                SignedLength = info.SignedLength,
                CoversWholeDocument = info.CoversWholeDocument,
                CertificateChainValid = info.CertificateChainValid,
                Timestamp = info.Timestamp,
                IntegrityValid = info.IntegrityValid,
                Errors = errors,
                IsValid = isValid
            };
        }

        /// <summary>
        /// A signature of a document is CMS over content of the type <c>id-data</c>. A signature that a key made for
        /// another protocol (a time-stamp token, a signed program) has another content type, and it must not count as
        /// the signature of a document when its digest happens to fit. The field of the structure is outside the
        /// signature, so the signed attribute is required to say the same; the two CMS libraries do not both compare them.
        /// The field is read from the bytes here: after it decoded a detached signature, the class of the platform
        /// reports the type that its caller gave, not the type in the structure.
        /// </summary>
        private static string? ContentTypeError(CmsCheck check, byte[] cms)
        {
            var (outer, field, carriesContent) = EncapsulatedContentType(cms);

            // The content type of the outer ContentInfo is outside the signature. Bouncy Castle reads the structure as
            // signed data whatever that field says, and the platform refuses another type: one file, two answers.
            if (outer != SignedDataContentTypeOid)
            {
                return $"The signature is not CMS signed data ({SignedDataContentTypeOid}): its structure states the type {outer ?? "(unreadable)"}.";
            }

            if (field != DataContentTypeOid)
            {
                return $"The signature is over content of the type {field ?? "(unreadable)"}, not over data ({DataContentTypeOid}).";
            }

            // Both sub-filters that are read here are detached signatures. Where the structure also carries content, the
            // two CMS libraries do not digest the same bytes: Bouncy Castle takes the bytes of the document, the platform
            // takes the carried content first and the bytes of the document after it.
            if (carriesContent)
            {
                return "The signature carries content of its own; the signature of a document is detached.";
            }

            // CMS requires the attribute wherever a signature has signed attributes (RFC 5652, section 5.3); the platform
            // does not ask for it, and without it nothing that the signature covers says what the content is
            if (check.HasSignedAttributes && check.SignedContentTypeOids.Count == 0)
            {
                return "The signed attributes do not name a content type.";
            }

            foreach (var signed in check.SignedContentTypeOids)
            {
                if (signed != DataContentTypeOid)
                {
                    return $"The signed attributes name the content type {signed ?? "(unreadable)"}, not data ({DataContentTypeOid}).";
                }
            }

            return null;
        }

        /// <summary>
        /// The content type of the outer <c>ContentInfo</c> of <paramref name="cms"/>, the <c>eContentType</c> of its
        /// SignedData (each null when it cannot be read), and whether anything follows that in <c>encapContentInfo</c>.
        /// </summary>
        private static (string? Outer, string? Type, bool CarriesContent) EncapsulatedContentType(byte[] cms)
        {
            string? outer = null;

            try
            {
                // ContentInfo { contentType, [0] SignedData { version, digestAlgorithms, encapContentInfo { eContentType, ... } ... } }
                var contentInfo = new AsnReader(cms, AsnEncodingRules.BER).ReadSequence();

                outer = contentInfo.ReadObjectIdentifier();

                var signedData = contentInfo.ReadSequence(new Asn1Tag(TagClass.ContextSpecific, 0, isConstructed: true)).ReadSequence();

                signedData.ReadInteger();
                signedData.ReadSetOf();

                var encapsulated = signedData.ReadSequence();
                var type = encapsulated.ReadObjectIdentifier();

                return (outer, type, encapsulated.HasData);
            }
            catch (AsnContentException)
            {
                return (outer, null, false);
            }
        }

        /// <summary>The object identifier in an encoded attribute value; null when the value is not one.</summary>
        private protected static string? ReadObjectIdentifier(byte[] value)
        {
            try
            {
                return AsnDecoder.ReadObjectIdentifier(value, AsnEncodingRules.BER, out var read) is { } oid && read == value.Length ? oid : null;
            }
            catch (AsnContentException)
            {
                return null;
            }
        }

        private static string? WeakAlgorithm(CmsCheck check) =>
            WeakDigest(check.DigestAlgorithmOid, "The signature")
            ?? (check.Signer is null ? null : WeakKey(check.Signer, "The signer's"));

        /// <summary>
        /// What makes the time stamp <paramref name="stamp"/>, whose signature and imprint are in order, unfit to move the
        /// time of the signer's check; null when nothing does.
        /// </summary>
        private static string? TimestampPolicyError(TimestampCheck stamp, DateTimeOffset now, PdfValidationOptions options)
        {
            // A token of the future would make a certificate valid that is not valid yet, and with it a signature that
            // nobody can have made at the time of this check.
            if (stamp.Time > now + MaxTimestampClockSkew)
            {
                return FormattableString.Invariant(
                    $"The timestamp states the time {stamp.Time.UtcDateTime:yyyy-MM-dd HH:mm:ss}Z, which is after the time of verification.");
            }

            try
            {
                if (stamp.Certificate is not null && TimestampPurposeError(stamp.Certificate) is { } purpose)
                {
                    return purpose;
                }

                if (options.AllowWeakAlgorithms)
                {
                    return null;
                }

                return WeakDigest(stamp.DigestAlgorithmOid, "The timestamp token")
                    ?? WeakDigest(stamp.ImprintAlgorithmOid, "The message imprint of the timestamp")
                    ?? (stamp.Certificate is null ? null : WeakKey(stamp.Certificate, "The timestamp authority's"));
            }
            catch (CryptographicException exception)
            {
                // a malformed certificate extension or key: fail closed, and the same way for both validators
                return $"The timestamp authority certificate could not be evaluated: {LibraryText.Of(exception)}";
            }
        }

        /// <summary>Tolerance for the clock of a time-stamping authority that runs ahead of the clock of this machine.</summary>
        private static readonly TimeSpan MaxTimestampClockSkew = TimeSpan.FromMinutes(5);

        /// <summary>
        /// RFC 3161, section 2.3: the certificate of a time-stamping authority has one extended key usage,
        /// id-kp-timeStamping, and nothing else. A key that may also sign code or documents is not a time-stamping key.
        /// </summary>
        private static string? TimestampPurposeError(X509Certificate2 certificate)
        {
            var usages = certificate.Extensions.OfType<X509EnhancedKeyUsageExtension>().ToList();

            return usages.Count == 1 && usages[0].EnhancedKeyUsages.Count == 1 && usages[0].EnhancedKeyUsages[0].Value == "1.3.6.1.5.5.7.3.8"
                ? null
                : "The timestamp authority certificate does not have time stamping as its one extended key usage.";
        }

        /// <param name="oid">The digest algorithm that <paramref name="what"/> names.</param>
        /// <param name="what">Start of the sentence, for example "The signature".</param>
        internal static string? WeakDigest(string? oid, string what)
        {
            // A list of what is accepted, not of what is refused. The digestAlgorithm field of a SignerInfo is not covered
            // by the signature, and both CMS libraries also read a weak digest under other names there (for example
            // sha1WithRSAEncryption for SHA-1 and md5WithRSAEncryption for MD5), so a list of weak names is never complete.
            if (AcceptedDigests.Contains(oid))
            {
                return null;
            }

            var digest = oid switch
            {
                "1.3.14.3.2.26" or "1.2.840.113549.1.1.5" or "1.3.14.3.2.29" => "SHA-1",
                "1.2.840.113549.2.5" or "1.2.840.113549.1.1.4" => "MD5",
                "1.2.840.113549.2.4" or "1.2.840.113549.1.1.3" => "MD4",
                "1.2.840.113549.2.2" or "1.2.840.113549.1.1.2" => "MD2",
                _ => null
            };

            return digest is not null
                ? $"{what} uses the weak digest algorithm {digest}."
                : $"{what} names the digest algorithm {oid ?? "(none)"}, which is not one of the " +
                  "accepted algorithms (SHA-256, SHA-384, SHA-512, SHA3-256, SHA3-384, SHA3-512).";
        }

        /// <summary>
        /// Key policy, also a list of what is accepted: RSA (also under the RSASSA-PSS identifier) from 2048 bits, EC from
        /// 224 bits, Ed25519, Ed448, ML-DSA and SLH-DSA. A key of a type that the policy does not know (DSA, for example)
        /// is refused: a size rule that is asked only of the types it knows lets every other type through.
        /// </summary>
        /// <param name="certificate">The certificate whose public key is judged.</param>
        /// <param name="whose">Start of the sentence, for example "The signer's".</param>
        internal static string? WeakKey(X509Certificate2 certificate, string whose)
        {
            var type = certificate.PublicKey.Oid.Value;

            switch (type)
            {
                case "1.2.840.113549.1.1.1":
                {
                    using var rsa = certificate.GetRSAPublicKey();

                    return rsa is { KeySize: >= 2048 }
                        ? null
                        : FormattableString.Invariant($"{whose} RSA key has only {rsa?.KeySize ?? 0} bits (at least 2048 are required).");
                }

                case "1.2.840.113549.1.1.10":
                {
                    // GetRSAPublicKey reads only the rsaEncryption identifier, so the modulus is measured here
                    var bits = RsaModulusBits(certificate.PublicKey.EncodedKeyValue.RawData);

                    return bits >= 2048
                        ? null
                        : FormattableString.Invariant($"{whose} RSA key has only {bits} bits (at least 2048 are required).");
                }

                case "1.2.840.10045.2.1":
                {
                    using var ecdsa = certificate.GetECDsaPublicKey();

                    return ecdsa is { KeySize: >= 224 }
                        ? null
                        : FormattableString.Invariant($"{whose} EC key has only {ecdsa?.KeySize ?? 0} bits (at least 224 are required).");
                }

                case "1.3.101.112" or "1.3.101.113": // Ed25519, Ed448
                    return null;
            }

            if (PublicKeyBounds.IsMlDsaOrSlhDsa(type))
            {
                return null;
            }

            return $"{whose} key is of the type {type ?? "(none)"}, which is not one of the accepted types " +
                   "(RSA, EC, Ed25519, Ed448, ML-DSA, SLH-DSA).";
        }

        /// <summary>Bit length of the modulus of an <c>RSAPublicKey</c>; 0 when the structure cannot be read.</summary>
        private static int RsaModulusBits(byte[] rsaPublicKey)
        {
            try
            {
                return PublicKeyBounds.Bits(new AsnReader(rsaPublicKey, AsnEncodingRules.BER).ReadSequence().ReadIntegerBytes().Span);
            }
            catch (AsnContentException)
            {
                return 0;
            }
        }

        /// <summary>Extended key usages under which a certificate may sign documents: e-mail protection, Microsoft and Adobe document signing, any.</summary>
        private static readonly string[] DocumentSigningUsages =
            ["1.3.6.1.5.5.7.3.4", "1.3.6.1.4.1.311.10.3.12", "1.2.840.113583.1.1.5", "2.5.29.37.0"];

        private static string? PurposeError(X509Certificate2 certificate)
        {
            var usage = certificate.Extensions.OfType<X509KeyUsageExtension>().FirstOrDefault();

            if (usage is not null && (usage.KeyUsages & (X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.NonRepudiation)) == 0)
            {
                return "The signer certificate's key usage does not allow digital signatures.";
            }

            var extended = certificate.Extensions.OfType<X509EnhancedKeyUsageExtension>().FirstOrDefault();

            if (extended is not null && !extended.EnhancedKeyUsages.Cast<Oid>().Any(oid => DocumentSigningUsages.Contains(oid.Value)))
            {
                return "The signer certificate is not intended for signing documents (extended key usage).";
            }

            return null;
        }

        private static PdfSignatureInfo Copy(PdfSignatureInfo info, long? signedLength = null, bool? coversWhole = null,
            X509Certificate2? certificate = null, PdfTimestampInfo? timestamp = null, bool? chainValid = null)
        {
            return new PdfSignatureInfo
            {
                FieldName = info.FieldName,
                SubFilter = info.SubFilter,
                SignerName = info.SignerName,
                Reason = info.Reason,
                Location = info.Location,
                ClaimedSigningTime = info.ClaimedSigningTime,
                SignerCertificate = certificate ?? info.SignerCertificate,
                SignedLength = signedLength ?? info.SignedLength,
                CoversWholeDocument = coversWhole ?? info.CoversWholeDocument,
                CertificateChainValid = chainValid ?? info.CertificateChainValid,
                Timestamp = timestamp ?? info.Timestamp
            };
        }

        /// <summary>
        /// The <c>signingCertificate(V2)</c> attribute pins the signer certificate; if it is present it must
        /// describe the certificate the signature was verified with (blocks certificate substitution).
        /// Null when the binding holds; otherwise the reason why it does not.
        /// </summary>
        private static string? SigningCertificateError(CmsCheck check, string? subFilter)
        {
            if (check.Signer is null)
            {
                return null;
            }

            if (check.SigningCertificateV2 is null && check.SigningCertificateV1 is null)
            {
                // ETSI.CAdES requires the attribute (it is what stops the certificate from being swapped); plain PKCS#7 may omit it
                return subFilter == "/ETSI.CAdES.detached"
                    ? "An ETSI.CAdES.detached signature must carry the signingCertificate (V2) attribute."
                    : null;
            }

            try
            {
                var (attribute, defaultAlgorithm) = check.SigningCertificateV2 is not null
                    ? (check.SigningCertificateV2, HashAlgorithmName.SHA256)
                    : (check.SigningCertificateV1, HashAlgorithmName.SHA1);

                var certificates = new AsnReader(attribute, AsnEncodingRules.BER).ReadSequence().ReadSequence();
                var certId = certificates.ReadSequence();
                var algorithm = defaultAlgorithm;

                if (check.SigningCertificateV2 is not null && certId.PeekTag() == Asn1Tag.Sequence)
                {
                    var oid = certId.ReadSequence().ReadObjectIdentifier();

                    algorithm = oid switch
                    {
                        PdfSigningAttributes.Sha256Oid => HashAlgorithmName.SHA256,
                        PdfSigningAttributes.Sha384Oid => HashAlgorithmName.SHA384,
                        PdfSigningAttributes.Sha512Oid => HashAlgorithmName.SHA512,
                        _ => throw new NotSupportedException($"signingCertificateV2 uses the unsupported hash {oid}")
                    };
                }

                var expected = certId.ReadOctetString();

                return CryptographicOperations.FixedTimeEquals(expected, check.Signer.GetCertHash(algorithm))
                    ? null
                    : "The signingCertificate attribute does not match the certificate the signature was verified with.";
            }
            catch (Exception exception) when (exception is AsnContentException or NotSupportedException or InvalidOperationException)
            {
                return $"The signingCertificate attribute could not be checked: {LibraryText.Of(exception)}";
            }
        }

        /// <summary>
        /// The trust anchors of a time-stamp authority: <see cref="PdfValidationOptions.TrustedTimestampCertificates"/> when
        /// the caller gave some, otherwise the anchors of the signer.
        /// </summary>
        private static X509Certificate2Collection TimestampAnchors(PdfValidationOptions options) =>
            options.TrustedTimestampCertificates is { Count: > 0 } ? options.TrustedTimestampCertificates : options.TrustedCertificates;

        private static (bool? Valid, List<string> Errors) BuildChain(X509Certificate2 certificate, X509Certificate2Collection extra,
            DateTimeOffset time, X509Certificate2Collection anchors, PdfValidationOptions options)
        {
            // the certificates come out of the document: a crowd of them is an attack on the chain engine, not a signature
            if (extra is { Count: > PdfLimits.MaxChainCertificates })
            {
                return (false, [$"More than {PdfLimits.MaxChainCertificates} certificates are embedded; the chain is not built."]);
            }

            // The chain engine verifies with the keys of these certificates, and the sender of the document chose them:
            // the bound on a key from outside holds here as it does before the signature check.
            if (PublicKeyBounds.Error(certificate, "The certificate's") is { } unfit)
            {
                return (false, [$"The chain is not built. {unfit}"]);
            }

            try
            {
                using var chain = new X509Chain();

                chain.ChainPolicy.RevocationMode = options.RevocationMode;
                chain.ChainPolicy.VerificationTime = time.LocalDateTime;
                chain.ChainPolicy.DisableCertificateDownloads = !options.AllowCertificateDownloads;
                chain.ChainPolicy.UrlRetrievalTimeout = options.UrlRetrievalTimeout;

                foreach (var candidate in extra ?? [])
                {
                    if (PublicKeyBounds.Error(candidate, "The certificate's") is null)
                    {
                        chain.ChainPolicy.ExtraStore.Add(candidate);
                    }
                }

                if (anchors is { Count: > 0 })
                {
                    chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
                    chain.ChainPolicy.CustomTrustStore.AddRange(anchors);
                }

                var valid = chain.Build(certificate);
                var errors = chain.ChainStatus
                    .Select(status => $"{status.Status}: {LibraryText.OneLine(status.StatusInformation)}")
                    .ToList();

                if (!valid && errors.Count == 0)
                {
                    errors.Add("The chain could not be built.");
                }

                return (valid, errors);
            }
            catch (Exception exception) when (exception is CryptographicException or ArgumentException)
            {
                // the chain engine gave up on these certificates (or on the time to check at): not trusted, and no exception
                // of an undocumented type for the caller
                return (false, [$"The chain could not be built: {LibraryText.Of(exception)}"]);
            }
        }

        private static string? ReadString(PdfDictionary dictionary, string key) =>
            dictionary.Find(key) is PdfEntry entry ? PdfText.Decode(dictionary.Text(entry)) : null;

        /// <summary>Parses a PDF date such as <c>D:20260102030405+01'00'</c>; null when malformed.</summary>
        internal static DateTimeOffset? ParseDate(string? value)
        {
            if (value is null)
            {
                return null;
            }

            var match = PdfDateRegex().Match(value.Trim());

            if (!match.Success)
            {
                return null;
            }

            static int Part(Group group, int fallback) => group.Success ? int.Parse(group.Value, CultureInfo.InvariantCulture) : fallback;

            try
            {
                var local = new DateTime(Part(match.Groups[1], 1970), Part(match.Groups[2], 1), Part(match.Groups[3], 1),
                    Part(match.Groups[4], 0), Part(match.Groups[5], 0), Part(match.Groups[6], 0), DateTimeKind.Unspecified);

                var offset = TimeSpan.Zero;

                if (match.Groups[7].Success && match.Groups[7].Value != "Z")
                {
                    offset = new TimeSpan(Part(match.Groups[8], 0), Part(match.Groups[9], 0), 0);

                    if (match.Groups[7].Value == "-")
                    {
                        offset = -offset;
                    }
                }

                return new DateTimeOffset(local, offset);
            }
            catch (Exception exception) when (exception is ArgumentException or FormatException or OverflowException)
            {
                return null;
            }
        }

        // ASCII digits only: \d would also match digits of other scripts, which int.Parse rejects
        [GeneratedRegex(@"^D:([0-9]{4})([0-9]{2})?([0-9]{2})?([0-9]{2})?([0-9]{2})?([0-9]{2})?(?:([Z+-])(?:([0-9]{2})'?(?:([0-9]{2})'?)?)?)?$")]
        private static partial Regex PdfDateRegex();

        /// <summary>What an implementation found out about one detached CMS signature.</summary>
        private protected sealed class CmsCheck
        {
            public bool SignatureValid { get; init; }

            public string? Error { get; init; }

            /// <summary>The signer's certificate as embedded in the CMS.</summary>
            public X509Certificate2? Signer { get; init; }

            /// <summary>OID of the digest algorithm the signer used over the signed attributes.</summary>
            public string? DigestAlgorithmOid { get; init; }

            /// <summary>All certificates embedded in the CMS (candidates for chain building).</summary>
            public X509Certificate2Collection Certificates { get; init; } = new();

            /// <summary>DER value of the signed <c>signingCertificateV2</c> attribute, or null.</summary>
            public byte[]? SigningCertificateV2 { get; init; }

            /// <summary>DER value of the signed <c>signingCertificate</c> (SHA-1) attribute, or null.</summary>
            public byte[]? SigningCertificateV1 { get; init; }

            /// <summary>The signature timestamp token found in the unsigned attributes, verified, or null when absent.</summary>
            public TimestampCheck? Timestamp { get; init; }

            /// <summary>
            /// Every value of every signed <c>content-type</c> attribute, as an OID (null for a value that is not one).
            /// Empty when the signature has no such attribute.
            /// </summary>
            public IReadOnlyList<string?> SignedContentTypeOids { get; init; } = [];

            /// <summary>Whether the signature has signed attributes at all (without them it is over the content itself).</summary>
            public bool HasSignedAttributes { get; init; }
        }

        /// <summary>What an implementation found out about the RFC 3161 token of a signature.</summary>
        private protected sealed class TimestampCheck
        {
            public DateTimeOffset Time { get; init; }

            /// <summary>Token signature valid and message imprint equal to the digest of the stamped signature value.</summary>
            public bool Valid { get; init; }

            public string? Error { get; init; }

            public X509Certificate2? Certificate { get; init; }

            public X509Certificate2Collection Certificates { get; init; } = new();

            /// <summary>OID of the digest algorithm the authority used over the signed attributes of the token.</summary>
            public string? DigestAlgorithmOid { get; init; }

            /// <summary>OID of the hash algorithm of the message imprint (the digest of the stamped signature value).</summary>
            public string? ImprintAlgorithmOid { get; init; }
        }
    }
}
