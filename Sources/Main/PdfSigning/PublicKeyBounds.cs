using System.Formats.Asn1;
using System.Globalization;
using System.Numerics;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;

namespace DevOnBike.Heimdall.PdfSigning
{
    /// <summary>
    /// What the public key of a certificate from outside (the signer of a document, the authority of a time stamp) must
    /// be before a CMS library gets it. The sender chooses that key, and a library checks a key with arithmetic before
    /// it checks a signature: Bouncy Castle 2.7.0 spent 4.1 seconds on one RSA key of 16 384 bits and the same on one DSA
    /// key whose two primes have that size (measured on 2027-01-02), and the time grows with the cube of the size.
    /// </summary>
    /// <remarks>
    /// This is a bound on work, not a judgement of strength: <see cref="AbstractPdfSignatureValidator.WeakKey"/> still
    /// decides which keys are strong enough, and <see cref="PdfValidationOptions.AllowWeakAlgorithms"/> turns only
    /// that rule off. So the list of types here is the list of that rule and DSA, which that option lets through.
    /// An EC key passes only when it names its curve.
    /// A key of another type is refused with every option: no code of the library verifies a signature with it on both
    /// stacks, and the decoder of an unknown type is work that the sender chooses.
    /// The numbers are read with BER, as Bouncy Castle reads them, so the size that is checked is the size that is used.
    /// </remarks>
    internal static class PublicKeyBounds
    {
        private const string Rsa = "1.2.840.113549.1.1.1";
        private const string RsaPss = "1.2.840.113549.1.1.10";
        private const string Dsa = "1.2.840.10040.4.1";
        private const string Ec = "1.2.840.10045.2.1";
        private const string Ed25519 = "1.3.101.112";
        private const string Ed448 = "1.3.101.113";

        /// <summary>The reason why the key of <paramref name="certificate"/> goes to no CMS library; null when it may.</summary>
        /// <param name="certificate">The certificate whose public key is judged.</param>
        /// <param name="whose">Start of the sentence, for example "The signer's".</param>
        public static string? Error(X509Certificate2 certificate, string whose)
        {
            ArgumentNullException.ThrowIfNull(certificate);

            var key = certificate.PublicKey;

            return Error(key.Oid.Value, key.EncodedParameters?.RawData, key.EncodedKeyValue?.RawData, whose);
        }

        /// <summary>
        /// The same for the certificate that the one signer of the time-stamp token <paramref name="token"/> names, read
        /// with the CMS class of the platform, which verifies nothing when it decodes. For the classes of the platform:
        /// <c>Rfc3161TimestampToken</c> verifies the signature of a token already when it decodes the token.
        /// Null when the key is not refused, and also when the token cannot be read here; the caller's next step then
        /// refuses it with its own reason.
        /// </summary>
        /// <param name="token">The encoded token (CMS SignedData).</param>
        /// <param name="whose">Start of the sentence.</param>
        /// <param name="whenFit">Gets the certificate when its key may go to a library.</param>
        public static UnfitTokenSigner? UnfitSignerOf(byte[] token, string whose, Action<X509Certificate2>? whenFit = null)
        {
            try
            {
                var cms = new SignedCms();

                cms.Decode(token);

                if (cms.SignerInfos.Count != 1 || cms.SignerInfos[0].Certificate is not { } named)
                {
                    return null;
                }

                if (Error(named, whose) is not { } error)
                {
                    whenFit?.Invoke(named);

                    return null;
                }

                var time = Rfc3161TimestampTokenInfo.TryDecode(cms.ContentInfo.Content, out var info, out _)
                    ? info.Timestamp
                    : default;

                return new UnfitTokenSigner(error, named, new X509Certificate2Collection(cms.Certificates), time);
            }
            catch (CryptographicException)
            {
                return null;
            }
        }

        /// <summary>The same for the three parts of a <c>SubjectPublicKeyInfo</c>.</summary>
        /// <param name="algorithm">The object identifier of the algorithm.</param>
        /// <param name="parameters">The encoded parameters of the algorithm; null or empty when it has none.</param>
        /// <param name="key">The content of the bit string that holds the key.</param>
        /// <param name="whose">Start of the sentence, for example "The signer's".</param>
        public static string? Error(string? algorithm, byte[]? parameters, byte[]? key, string whose)
        {
            switch (algorithm)
            {
                case Rsa or RsaPss:
                    return RsaError(key, whose);

                case Dsa:
                    return DsaError(parameters, key, whose);

                case Ec:
                    return EcError(parameters, whose);

                case Ed25519 or Ed448:
                    return null;
            }

            if (IsMlDsaOrSlhDsa(algorithm))
            {
                return null;
            }

            return $"{whose} key is of the type {algorithm ?? "(none)"}, which is not verified " +
                   "(RSA, EC, Ed25519, Ed448, ML-DSA, SLH-DSA and DSA are).";
        }

        /// <summary>The sizes of the two numbers of the RSA key of <paramref name="certificate"/>; zeros when the key has another type or cannot be read.</summary>
        public static (int Modulus, int Exponent) RsaBits(X509Certificate2 certificate)
        {
            if (certificate.PublicKey is not { Oid.Value: Rsa or RsaPss, EncodedKeyValue.RawData: { } key })
            {
                return default;
            }

            try
            {
                var numbers = new AsnReader(key, AsnEncodingRules.BER).ReadSequence();

                return (Bits(numbers.ReadIntegerBytes().Span), Bits(numbers.ReadIntegerBytes().Span));
            }
            catch (AsnContentException)
            {
                return default;
            }
        }

        /// <summary>ML-DSA-44/65/87 are 2.16.840.1.101.3.4.3.17 to .19, the twelve SLH-DSA parameter sets are .20 to .31.</summary>
        public static bool IsMlDsaOrSlhDsa(string? algorithm)
        {
            const string nist = "2.16.840.1.101.3.4.3.";

            return algorithm is not null && algorithm.StartsWith(nist, StringComparison.Ordinal)
                && int.TryParse(algorithm.AsSpan(nist.Length), NumberStyles.None, CultureInfo.InvariantCulture, out var arc)
                && arc is >= 17 and <= 31;
        }

        /// <summary>Bit length of a non-negative INTEGER as it is encoded; leading zero bytes do not count.</summary>
        public static int Bits(ReadOnlySpan<byte> integer)
        {
            while (integer.Length > 0 && integer[0] == 0)
            {
                integer = integer[1..];
            }

            return integer.Length == 0 ? 0 : (integer.Length * 8) - BitOperations.LeadingZeroCount((uint)integer[0] << 24);
        }

        private static string? RsaError(byte[]? key, string whose)
        {
            int modulus, exponent;

            try
            {
                var reader = new AsnReader(key ?? [], AsnEncodingRules.BER);
                var sequence = reader.ReadSequence();

                modulus = Bits(sequence.ReadIntegerBytes().Span);
                exponent = Bits(sequence.ReadIntegerBytes().Span);

                sequence.ThrowIfNotEmpty();
                reader.ThrowIfNotEmpty();
            }
            catch (AsnContentException)
            {
                return $"{whose} RSA key cannot be read.";
            }

            if (modulus > PdfLimits.MaxRsaKeyBits)
            {
                return FormattableString.Invariant(
                    $"{whose} RSA key has {modulus} bits (at most {PdfLimits.MaxRsaKeyBits} are verified).");
            }

            if (exponent > PdfLimits.MaxRsaExponentBits)
            {
                return FormattableString.Invariant(
                    $"{whose} RSA key has a public exponent of {exponent} bits (at most {PdfLimits.MaxRsaExponentBits} are verified).");
            }

            return null;
        }

        /// <summary>
        /// An EC key passes when it names its curve. A certificate must do that (RFC 5480, section 2.1.1). A key that
        /// states the numbers of a curve of its own gives the library numbers of any size to compute with, and no
        /// limit here is asked of them.
        /// </summary>
        private static string? EcError(byte[]? parameters, string whose)
        {
            try
            {
                var reader = new AsnReader(parameters ?? [], AsnEncodingRules.BER);

                reader.ReadObjectIdentifier();
                reader.ThrowIfNotEmpty();

                return null;
            }
            catch (AsnContentException)
            {
                return $"{whose} EC key does not name its curve (a curve that the key states itself is not verified).";
            }
        }

        private static string? DsaError(byte[]? parameters, byte[]? key, string whose)
        {
            int p, q, g, y;

            try
            {
                // a DSA key without its own parameters (they come from the issuer then) is read by neither stack
                var reader = new AsnReader(parameters ?? [], AsnEncodingRules.BER);
                var sequence = reader.ReadSequence();

                p = Bits(sequence.ReadIntegerBytes().Span);
                q = Bits(sequence.ReadIntegerBytes().Span);
                g = Bits(sequence.ReadIntegerBytes().Span);

                sequence.ThrowIfNotEmpty();
                reader.ThrowIfNotEmpty();

                var value = new AsnReader(key ?? [], AsnEncodingRules.BER);

                y = Bits(value.ReadIntegerBytes().Span);

                value.ThrowIfNotEmpty();
            }
            catch (AsnContentException)
            {
                return $"{whose} DSA key cannot be read.";
            }

            if (p > PdfLimits.MaxDsaKeyBits || q > PdfLimits.MaxDsaSubgroupBits)
            {
                return FormattableString.Invariant(
                    $"{whose} DSA key has primes of {p} and {q} bits (at most {PdfLimits.MaxDsaKeyBits} and {PdfLimits.MaxDsaSubgroupBits} are verified).");
            }

            if (g > p || y > p)
            {
                return $"{whose} DSA key has a generator or a public value that is longer than its prime.";
            }

            return null;
        }
    }
}
