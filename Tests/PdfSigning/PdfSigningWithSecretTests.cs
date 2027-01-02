using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using DevOnBike.Heimdall.PdfSigning;
using DevOnBike.Heimdall.PdfSigning.Abstractions;
using DevOnBike.Heimdall.Primitives;
using Microsoft.AspNetCore.DataProtection;

namespace DevOnBike.Security.Tests.PdfSigning
{
    /// <summary>
    /// <see cref="PdfSigningOptions.PrivateKey"/>: the certificate has its public part only, and the key comes from a
    /// secret. The wipe of the key buffers is in <c>SecretWipeTests</c>, the dump in <see cref="PdfSigningKeyDumpTests"/>.
    /// </summary>
    public sealed class PdfSigningWithSecretTests
    {
        public static TheoryData<string, string> Rows() => new()
        {
            { "microsoft", "rsa" },
            { "microsoft", "ecdsa" },
            { "bouncycastle", "rsa" },
            { "bouncycastle", "ecdsa" }
        };

        private static IPdfSigner Signer(string name) => name == "microsoft" ? new MicrosoftPdfSigner() : new BouncyCastlePdfSigner();

        private static X509Certificate2 WithKey(string algorithm) => algorithm == "rsa" ? TestCertificates.Rsa : TestCertificates.Ecdsa;

        private static X509Certificate2 PublicPart(X509Certificate2 certificate) => X509CertificateLoader.LoadCertificate(certificate.RawData);

        internal static byte[] Pkcs8(X509Certificate2 certificate)
        {
            using AsymmetricAlgorithm key = (AsymmetricAlgorithm)certificate.GetRSAPrivateKey() ?? certificate.GetECDsaPrivateKey();

            return key.ExportPkcs8PrivateKey();
        }

        [Theory]
        [MemberData(nameof(Rows))]
        public void Sign_WithASealedKey_Should_GiveADocumentThatBothValidatorsAccept(string name, string algorithm)
        {
            // Arrange
            using var certificate = PublicPart(WithKey(algorithm));
            using var vault = SecretVault.Create();
            using var key = vault.Seal(Pkcs8(WithKey(algorithm)));

            Assert.False(certificate.HasPrivateKey);

            // Act
            var signed = Signer(name).Sign(TestPdf.Create(), new PdfSigningOptions { Certificate = certificate, PrivateKey = key });

            // Assert
            foreach (var validator in new IPdfSignatureValidator[] { new MicrosoftPdfSignatureValidator(), new BouncyCastlePdfSignatureValidator() })
            {
                var info = Assert.Single(validator.Validate(signed, TestPdf.IntegrityOnly));

                Assert.True(info.IsValid, string.Join("; ", info.Errors));
                Assert.Equal(certificate.Thumbprint, info.SignerCertificate.Thumbprint);
            }
        }

        // RSA with PKCS#1 padding is deterministic, so the two ways to give the key must write the same bytes.
        [Theory]
        [InlineData("microsoft")]
        [InlineData("bouncycastle")]
        public void Sign_WithASecret_Should_GiveTheDocumentOfTheKeyInTheCertificate(string name)
        {
            // Arrange
            var time = new DateTimeOffset(2027, 1, 2, 3, 4, 5, TimeSpan.Zero);
            var pdf = TestPdf.Create();
            using var certificate = PublicPart(TestCertificates.Rsa);
            using var key = new Secret(Pkcs8(TestCertificates.Rsa));

            // Act
            var expected = Signer(name).Sign(pdf, new PdfSigningOptions { Certificate = TestCertificates.Rsa, SigningTime = time });
            var signed = Signer(name).Sign(pdf, new PdfSigningOptions { Certificate = certificate, PrivateKey = key, SigningTime = time });

            // Assert
            Assert.Equal(expected, signed);
        }

        [Theory]
        [MemberData(nameof(Rows))]
        public async Task TheSecret_Should_BeReadOnce_AndBeWipedBeforeTheTimeStampRequest(string name, string algorithm)
        {
            // Arrange
            using var certificate = PublicPart(WithKey(algorithm));
            var key = new RecordingSecret(Pkcs8(WithKey(algorithm)));
            var client = new ClientThatLooksAtTheKey(key);
            var options = new PdfSigningOptions { Certificate = certificate, PrivateKey = key, TimestampClient = client };

            // Act, Assert: the client ends each signature with its exception, after it looked
            Assert.Throws<TimeoutException>(() => Signer(name).Sign(TestPdf.Create(), options));
            Assert.Equal((1, true), client.Seen);

            await Assert.ThrowsAsync<TimeoutException>(() => Signer(name).SignAsync(TestPdf.Create(), options));
            Assert.Equal((2, true), client.Seen);
        }

        public static TheoryData<string, string, string> WrongKeys()
        {
            var rows = new TheoryData<string, string, string>();

            foreach (var name in new[] { "microsoft", "bouncycastle" })
            {
                foreach (var algorithm in new[] { "rsa", "ecdsa" })
                {
                    foreach (var key in new[] { "another key of the type", "a key of another type", "no key", "an empty secret", "one byte", "a cut key", "the certificate" })
                    {
                        rows.Add(name, algorithm, key);
                    }
                }
            }

            return rows;
        }

        internal static byte[] WrongKey(string algorithm, string kind)
        {
            var right = Pkcs8(WithKey(algorithm));

            return kind switch
            {
                "another key of the type" => Pkcs8(algorithm == "rsa" ? TestCertificates.CreateRsa("CN=Another") : TestCertificates.CreateEcdsa("CN=Another")),
                "a key of another type" => Pkcs8(WithKey(algorithm == "rsa" ? "ecdsa" : "rsa")),
                "no key" => RandomNumberGenerator.GetBytes(right.Length),
                "an empty secret" => [],
                "one byte" => [0x30],
                "a cut key" => right[..^1],
                _ => WithKey(algorithm).RawData
            };
        }

        [Theory]
        [MemberData(nameof(WrongKeys))]
        public void ASecretThatIsNotTheKeyOfTheCertificate_Should_BeAnArgumentException(string name, string algorithm, string kind)
        {
            // Arrange: the certificate has the right private key, and it must not be used in place of the wrong secret
            using var key = new Secret(WrongKey(algorithm, kind));
            var options = new PdfSigningOptions { Certificate = WithKey(algorithm), PrivateKey = key };

            Assert.True(options.Certificate.HasPrivateKey);

            // Act
            var error = Assert.Throws<ArgumentException>(() => Signer(name).Sign(TestPdf.Create(), options));

            // Assert
            Assert.Equal(nameof(PdfSigningOptions.PrivateKey), error.ParamName);
        }

        [Theory]
        [InlineData("microsoft")]
        [InlineData("bouncycastle")]
        public void AnEcKeyWithCurveParametersInPlaceOfTheName_Should_BeAnArgumentExceptionThatSaysSo(string name)
        {
            // Arrange: the same key as in the certificate, in the other form
            using var certificate = PublicPart(TestCertificates.Ecdsa);
            using var ecdsa = TestCertificates.Ecdsa.GetECDsaPrivateKey();
            using var other = ECDsa.Create(ecdsa.ExportExplicitParameters(true));
            using var key = new Secret(other.ExportPkcs8PrivateKey());

            // Act
            var error = Assert.Throws<ArgumentException>(() => Signer(name).Sign(TestPdf.Create(), new PdfSigningOptions { Certificate = certificate, PrivateKey = key }));

            // Assert
            Assert.Equal(nameof(PdfSigningOptions.PrivateKey), error.ParamName);
            Assert.Contains("must name its curve", error.Message);
        }

        [Theory]
        [InlineData("microsoft")]
        [InlineData("bouncycastle")]
        public void ACertificateWithoutAKey_AndNoSecret_Should_BeAnArgumentException(string name)
        {
            using var certificate = PublicPart(TestCertificates.Rsa);

            var error = Assert.Throws<ArgumentException>(() => Signer(name).Sign(TestPdf.Create(), new PdfSigningOptions { Certificate = certificate }));

            Assert.Equal(nameof(PdfSigningOptions.Certificate), error.ParamName);
        }

        [Theory]
        [MemberData(nameof(Rows))]
        public void ADisposedOrDamagedSecret_Should_KeepItsOwnException(string name, string algorithm)
        {
            // Arrange
            using var certificate = PublicPart(WithKey(algorithm));
            using var vault = SecretVault.Create();
            using var damaged = vault.Seal(Pkcs8(WithKey(algorithm)));
            var disposed = vault.Seal(Pkcs8(WithKey(algorithm)));

            damaged.Record[^1] ^= 1;
            disposed.Dispose();

            // Act, Assert: the caller can tell a wrong key from a secret that did not open
            Assert.Throws<ObjectDisposedException>(() => Signer(name).Sign(TestPdf.Create(), new PdfSigningOptions { Certificate = certificate, PrivateKey = disposed }));
            Assert.ThrowsAny<CryptographicException>(() => Signer(name).Sign(TestPdf.Create(), new PdfSigningOptions { Certificate = certificate, PrivateKey = damaged }));
        }

        /// <summary>Records how often the key was read at the moment of the request, and if its buffer held zeros.</summary>
        private sealed class ClientThatLooksAtTheKey(RecordingSecret key) : ITimestampClient
        {
            public (int Reads, bool Wiped) Seen { get; private set; }

            public byte[] GetTimestampToken(byte[] digest, HashAlgorithmName hashAlgorithm)
            {
                Seen = (key.Reads, key.LastBuffer.All(b => b == 0));

                throw new TimeoutException();
            }

            public Task<byte[]> GetTimestampTokenAsync(byte[] digest, HashAlgorithmName hashAlgorithm, CancellationToken cancellationToken = default)
            {
                return Task.FromResult(GetTimestampToken(digest, hashAlgorithm));
            }
        }
    }
}
