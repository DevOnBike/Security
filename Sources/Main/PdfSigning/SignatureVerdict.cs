using System.Security.Cryptography.X509Certificates;

namespace DevOnBike.Heimdall.PdfSigning
{
    /// <summary>
    /// What the validator found out about the signature in one byte range. It does not depend on the form field, so fields
    /// that name the same range share one check.
    /// </summary>
    internal sealed record SignatureVerdict
    {
        /// <summary>The signature is genuine and matches the signed bytes.</summary>
        public bool Integrity { get; init; }

        /// <summary>Why the signature is not valid; empty when it is.</summary>
        public IReadOnlyList<string> Errors { get; init; } = [];

        public X509Certificate2? Signer { get; init; }

        public PdfTimestampInfo? Timestamp { get; init; }

        public bool? ChainValid { get; init; }

        public static SignatureVerdict Refused(string error) => new() { Errors = [error] };

        /// <summary>
        /// The same verdict with certificate objects of its own: a caller can dispose the certificates of one field and still read
        /// those of the next one.
        /// </summary>
        public SignatureVerdict ForAnotherField() => this with
        {
            Signer = Copy(Signer),
            Timestamp = Timestamp is null ? null : new PdfTimestampInfo
            {
                Time = Timestamp.Time,
                IsValid = Timestamp.IsValid,
                Certificate = Copy(Timestamp.Certificate),
                CertificateChainValid = Timestamp.CertificateChainValid,
                Error = Timestamp.Error
            }
        };

        private static X509Certificate2? Copy(X509Certificate2? certificate) =>
            certificate is null ? null : X509CertificateLoader.LoadCertificate(certificate.RawData);
    }
}
