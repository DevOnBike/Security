using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace DevOnBike.Security.Tests.PdfSigning
{
    internal static class TestCertificates
    {
        public static X509Certificate2 Rsa { get; } = CreateRsa("CN=Heimdall PDF RSA");

        public static X509Certificate2 Ecdsa { get; } = CreateEcdsa("CN=Heimdall PDF ECDSA");

        public static X509Certificate2 CreateRsa(string subject)
        {
            using var key = RSA.Create(2048);
            var request = new CertificateRequest(subject, key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);

            return Reload(request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30)));
        }

        /// <summary>An RSA certificate with chosen key size, key usage and extended key usage (null = extension absent).</summary>
        public static X509Certificate2 CreateCustom(string subject, int rsaBits = 2048, X509KeyUsageFlags? usage = null, string extendedUsage = null)
        {
            using var key = RSA.Create(rsaBits);
            var request = new CertificateRequest(subject, key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);

            if (usage is { } flags)
            {
                request.CertificateExtensions.Add(new X509KeyUsageExtension(flags, true));
            }

            if (extendedUsage is not null)
            {
                request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid(extendedUsage)], false));
            }

            return Reload(request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30)));
        }

        public static X509Certificate2 CreateEcdsa(string subject)
        {
            using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var request = new CertificateRequest(subject, key, HashAlgorithmName.SHA256);

            return Reload(request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30)));
        }

        /// <summary>A self-signed certificate that may be used for time stamping only (critical id-kp-timeStamping EKU).</summary>
        public static X509Certificate2 CreateTimestampAuthority(string subject)
        {
            using var key = RSA.Create(2048);
            var request = new CertificateRequest(subject, key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);

            request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
            request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
            request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid("1.3.6.1.5.5.7.3.8")], true));

            return Reload(request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30)));
        }

        /// <summary>The extensions of a time-stamping certificate: not a CA, digital signature, critical id-kp-timeStamping.</summary>
        public static void TimestampAuthorityExtensions(CertificateRequest request)
        {
            request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
            request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
            request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid("1.3.6.1.5.5.7.3.8")], true));
        }

        /// <summary>The extensions of a certification authority.</summary>
        public static void AuthorityExtensions(CertificateRequest request)
        {
            request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
            request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        }

        /// <summary>A self-signed RSA certificate with a chosen validity period.</summary>
        public static X509Certificate2 CreateSelfSigned(string subject, DateTimeOffset notBefore, DateTimeOffset notAfter, Action<CertificateRequest> extend = null,
            int rsaBits = 2048)
        {
            using var key = RSA.Create(rsaBits);
            var request = new CertificateRequest(subject, key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);

            extend?.Invoke(request);

            return Reload(request.CreateSelfSigned(notBefore, notAfter));
        }

        /// <summary>An RSA certificate issued with the key of <paramref name="issuer"/>, with a chosen validity period.</summary>
        public static X509Certificate2 CreateIssued(X509Certificate2 issuer, string subject, DateTimeOffset notBefore, DateTimeOffset notAfter,
            Action<CertificateRequest> extend = null)
        {
            using var key = RSA.Create(2048);
            var request = new CertificateRequest(subject, key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);

            extend?.Invoke(request);

            var serial = RandomNumberGenerator.GetBytes(8);

            serial[0] = (byte)((serial[0] & 0x7F) | 0x01);

            using var issuerKey = issuer.GetRSAPrivateKey()!;
            using var certificate = request.Create(issuer.SubjectName, X509SignatureGenerator.CreateForRSA(issuerKey, RSASignaturePadding.Pkcs1),
                notBefore, notAfter, serial);

            return Reload(certificate.CopyWithPrivateKey(key));
        }

        private static X509Certificate2 Reload(X509Certificate2 certificate)
        {
            // detach the certificate from the (disposed) key object that created it
            using (certificate)
            {
                // EphemeralKeySet is not supported on macOS (PlatformNotSupportedException)
                var flags = OperatingSystem.IsMacOS()
                    ? X509KeyStorageFlags.Exportable
                    : X509KeyStorageFlags.Exportable | X509KeyStorageFlags.EphemeralKeySet;

                return X509CertificateLoader.LoadPkcs12(
                    certificate.Export(X509ContentType.Pfx),
                    password: null,
                    flags);
            }
        }
    }
}
