using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using DevOnBike.Heimdall.Exceptions;
using DevOnBike.Heimdall.PdfSigning;

namespace DevOnBike.Security.Tests.PdfSigning
{
    /// <summary>
    /// The work that the signatures of one document cost. Each signature covers the document from its first byte, so a digest for each
    /// of them from the start made 100 signatures of a 48 MB document cost 14 seconds, whether they were genuine or not. The
    /// signatures now share the digest of the bytes before their gaps (<see cref="SignedDocument"/>), and the document has a
    /// budget (<see cref="PdfSignatureBudget"/>). The tests count bytes and keys and do not measure time.
    /// </summary>
    public sealed class SignatureWorkTests
    {
        private const string SameBytes = "digest the same bytes many times";
        private const string TooManyKeys = "the RSA keys of its signatures are too many";

        private static byte[] Random(int length)
        {
            var bytes = new byte[length];

            new Random(5).NextBytes(bytes);

            return bytes;
        }

        private static string Refusal(Action action) => Assert.Throws<MalformedPdfException>(action).Message;

        // ------------------------------------------------------------ the shared digest

        public static TheoryData<string, HashAlgorithmName> Algorithms() => new()
        {
            { PdfSigningAttributes.Sha256Oid, HashAlgorithmName.SHA256 },
            { PdfSigningAttributes.Sha384Oid, HashAlgorithmName.SHA384 },
            { PdfSigningAttributes.Sha512Oid, HashAlgorithmName.SHA512 },
            { "2.16.840.1.101.3.4.2.8", HashAlgorithmName.SHA3_256 },
            { "2.16.840.1.101.3.4.2.9", HashAlgorithmName.SHA3_384 },
            { "2.16.840.1.101.3.4.2.10", HashAlgorithmName.SHA3_512 },
            { "1.3.14.3.2.26", HashAlgorithmName.SHA1 },
            { "1.2.840.113549.2.5", HashAlgorithmName.MD5 }
        };

        [Theory]
        [MemberData(nameof(Algorithms))]
        public void TheSharedDigest_Should_BeTheDigestOfTheSignedBytes(string oid, HashAlgorithmName algorithm)
        {
            var pdf = Random(10_000);

            // gaps in another order than in the document, two with the same start, and one at each end
            PdfByteRange[] ranges = [new(5_000, 6_000, 4_000), new(1, 2, 9_998), new(700, 900, 50), new(5_000, 5_500, 1), new(9_998, 10_000, 0)];

            using var document = new SignedDocument(pdf, ranges.Select(x => x.GapStart));

            foreach (var range in ranges.Concat(ranges.Reverse()))
            {
                byte[] signed = [.. pdf[..range.GapStart], .. pdf.AsSpan(range.GapEnd, range.TailLength)];
                var content = new SignedContent(document, range);

                Assert.Equal(signed, content.Copy(oid));

                if (oid.StartsWith("2.16.840.1.101.3.4.2.", StringComparison.Ordinal) && algorithm.Name!.StartsWith("SHA3", StringComparison.Ordinal) && !SHA3_256.IsSupported)
                {
                    Assert.Null(content.Digest(oid)); // then the library gets the copy

                    continue;
                }

                Assert.Equal(CryptographicOperations.HashData(algorithm, signed), content.Digest(oid));
            }
        }

        [Theory]
        [InlineData("2.16.840.1.101.3.4.2.4")]   // SHA-224
        [InlineData("1.2.840.113549.1.1.5")]     // SHA-1 under the name of a signature algorithm
        [InlineData(null)]
        public void AnotherDigestAlgorithm_Should_BeLeftToTheLibrary(string oid)
        {
            using var document = new SignedDocument(Random(100), [10]);

            Assert.Null(new SignedContent(document, new PdfByteRange(10, 20, 80)).Digest(oid));
        }

        [Fact]
        public void TheSignaturesOfADocumentThatIsSignedAgainAndAgain_Should_ReadItTwice()
        {
            // a revision of 400 KB for each signature; digests from the start would read 2 GB, and the budget is 576 MB
            const int revision = 400_000;

            var pdf = new byte[PdfLimits.MaxSignatures * revision];
            var ranges = Enumerable.Range(0, PdfLimits.MaxSignatures).Select(i => new PdfByteRange(i * revision + 1_000, i * revision + 2_000, revision - 2_000)).ToList();

            using var document = new SignedDocument(pdf, ranges.Select(x => x.GapStart));

            foreach (var range in ranges)
            {
                document.Digest(HashAlgorithmName.SHA256, range);
            }

            // what is left of the budget is all of it, less two reads of the document (less the gaps and the last revision)
            document.Budget.Spend(PdfLimits.MinSignatureWork + PdfLimits.MaxSignatureWorkPerByte * pdf.LongLength - 2L * pdf.Length);

            Assert.Contains(SameBytes, Refusal(() => document.Budget.Spend(600_000)), StringComparison.Ordinal);
        }

        [Fact]
        public void ADocumentWithManySignatures_Should_BeValid()
        {
            // 30 signatures over 12 MB: the digests from the start, 360 MB, are more than the budget of 352 MB
            const int signatures = 30;

            var pdf = TestPdf.Create(extraObjects: $"<< /Length 12000000 >>\nstream\n{new string('x', 12_000_000)}\nendstream");

            for (var i = 0; i < signatures; i++)
            {
                pdf = (i % 2 == 0 ? (AbstractPdfSigner)new MicrosoftPdfSigner() : new BouncyCastlePdfSigner())
                    .Sign(pdf, new PdfSigningOptions { Certificate = i % 3 == 0 ? TestCertificates.Ecdsa : TestCertificates.Rsa, SignatureSize = 4096 });
            }

            foreach (var validator in PdfSignatures.Validators())
            {
                var results = validator.Validate(pdf, TestPdf.IntegrityOnly);

                Assert.Equal(signatures, results.Count);
                Assert.All(results, x => Assert.True(x.IsValid, string.Join("; ", x.Errors)));
            }
        }

        // ------------------------------------------------------------ the budget

        [Theory]
        [InlineData(true)]
        [InlineData(false)]
        public void SignaturesThatCoverTheSameBytesInAnotherWay_Should_BeRefused(bool signedAttributes)
        {
            var structure = new SignedDataForge(TestCertificates.Rsa)
            {
                Attributes = signedAttributes ? [SignedDataForge.ContentTypeAttribute(), SignedDataForge.DigestAttribute(new byte[32])] : null
            }.Create([1]);

            // each field leaves out one byte more at the end, so no two of them share a digest
            byte[] Document(int fields) => SignatureFieldsPdf.Create(fields, [structure], 8_000_000, (i, gaps, length) => (gaps[0].Start, gaps[0].End, length - gaps[0].End - i));

            foreach (var validator in PdfSignatures.Validators())
            {
                Assert.Equal(10, validator.Validate(Document(10), TestPdf.IntegrityOnly).Count); // control: a few of them cost what they cost
                Assert.Contains(SameBytes, Refusal(() => validator.Validate(Document(60), TestPdf.IntegrityOnly)), StringComparison.Ordinal);
            }
        }

        [Fact]
        public void LargeStructures_Should_CountForTheDocument()
        {
            // one structure of 1 MB that 60 fields name with ranges of their own
            var structure = new SignedDataForge(TestCertificates.Rsa) { MoreCertificates = [[0x04, 0x83, 0x0F, 0x42, 0x40, .. new byte[1_000_000]]] }.Create([1]);
            var pdf = SignatureFieldsPdf.Create(60, [structure], 100, (i, gaps, length) => (gaps[0].Start, gaps[0].End, length - gaps[0].End - i));
            var validator = new CountingSignatureValidator();

            Assert.Contains(SameBytes, Refusal(() => validator.Validate(pdf, TestPdf.IntegrityOnly)), StringComparison.Ordinal);
            Assert.InRange(validator.Checks, 10, 20);
        }

        [Fact]
        public void TheTextOfALongContentsValue_Should_CountForTheDocument()
        {
            // a small structure and 4 MB of zero padding, which are 8 MB of hexadecimal digits that each field decodes again
            byte[] structure = [.. new SignedDataForge(TestCertificates.Rsa).Create([1]), .. new byte[4_000_000]];
            var pdf = SignatureFieldsPdf.Create(60, [structure], 100, (i, gaps, length) => (gaps[0].Start, gaps[0].End, length - gaps[0].End - i));
            var validator = new CountingSignatureValidator();

            Assert.Contains(SameBytes, Refusal(() => validator.Validate(pdf, TestPdf.IntegrityOnly)), StringComparison.Ordinal);
            Assert.InRange(validator.Checks, 30, 45);
        }

        [Fact]
        public void TheElementsOfAStructure_Should_CountForTheDocument()
        {
            // 30 KB with 3300 attributes: on Windows the platform took 0.14 seconds for each field that names them
            var structure = new SignedDataForge(TestCertificates.Rsa) { Attributes = [.. Enumerable.Range(0, 3_300).Select(i => SignedDataForge.Attribute($"1.2.{i}.7"))] }.Create([1]);
            var pdf = SignatureFieldsPdf.Create(60, [structure], 100, (i, gaps, length) => (gaps[0].Start, gaps[0].End, length - gaps[0].End - i));
            var validator = new CountingSignatureValidator();

            Assert.Contains(SameBytes, Refusal(() => validator.Validate(pdf, TestPdf.IntegrityOnly)), StringComparison.Ordinal);
            Assert.InRange(validator.Checks, 5, 8);
        }

        [Theory]
        [InlineData(3, false)]
        [InlineData(9, true)]
        public void TheElementsOfATimestampToken_Should_CountForTheDocument(int signatures, bool refused)
        {
            var token = new SignedDataForge(TestCertificates.Rsa) { Attributes = [.. Enumerable.Repeat(SignedDataForge.Attribute("1.2.3"), 3_300)] }.Create([1]);
            var pdf = TestPdf.Create();

            for (var i = 0; i < signatures; i++)
            {
                pdf = new MicrosoftPdfSigner().Sign(pdf, new PdfSigningOptions { Certificate = TestCertificates.Ecdsa, TimestampClient = new ClientWithTokens(() => token), SignatureSize = 65_536 });
            }

            foreach (var validator in PdfSignatures.Validators())
            {
                if (refused)
                {
                    Assert.Contains(SameBytes, Refusal(() => validator.Validate(pdf, TestPdf.IntegrityOnly)), StringComparison.Ordinal);
                }
                else
                {
                    Assert.All(validator.Validate(pdf, TestPdf.IntegrityOnly), x => Assert.False(x.Timestamp!.IsValid));
                }
            }
        }

        // Bouncy Castle computes MD2 at 14 MB in a second, and the platform does not have it
        [Theory]
        [InlineData("2.16.840.1.101.3.4.2.4", 2)]      // SHA-224
        [InlineData("1.2.840.113549.1.1.5", 2)]        // SHA-1 under the name of a signature algorithm
        [InlineData("2.16.840.1.101.3.4.2.8", 2)]      // SHA3-256, where the platform does not have it
        [InlineData("1.2.840.113549.2.2", 32)]         // MD2
        [InlineData("1.2.840.113549.1.1.2", 32)]       // MD2 under the name of a signature algorithm
        [InlineData("1.0.10118.3.0.55", 32)]           // Whirlpool
        [InlineData(null, 32)]
        public void ACopyForALibrary_Should_CostWhatItsDigestCosts(string oid, int workPerByte)
        {
            var pdf = new byte[1_000];

            using var document = new SignedDocument(pdf, [100]);

            new SignedContent(document, new PdfByteRange(100, 200, 800)).Copy(oid);

            document.Budget.Spend(PdfLimits.MinSignatureWork + PdfLimits.MaxSignatureWorkPerByte * pdf.Length - 900 * workPerByte);

            Assert.Contains(SameBytes, Refusal(() => document.Budget.Spend(1)), StringComparison.Ordinal);
        }

        [Fact]
        public void ASlowDigest_Should_CountAsOne_InBothValidators()
        {
            byte[] Document(string digest)
            {
                var structure = new SignedDataForge(TestCertificates.Rsa) { DigestOid = digest }.Create([1]);

                return SignatureFieldsPdf.Create(20, [structure], 1_000_000, (i, gaps, length) => (gaps[0].Start, gaps[0].End, length - gaps[0].End - i));
            }

            foreach (var validator in PdfSignatures.Validators())
            {
                Assert.Equal(20, validator.Validate(Document("2.16.840.1.101.3.4.2.4"), TestPdf.IntegrityOnly).Count);
                Assert.Contains(SameBytes, Refusal(() => validator.Validate(Document("1.2.840.113549.2.2"), TestPdf.IntegrityOnly)), StringComparison.Ordinal);
            }
        }

        [Fact]
        public void TheBudget_Should_CountBytes()
        {
            var budget = new PdfSignatureBudget(1_000);

            budget.Spend(PdfLimits.MinSignatureWork + 8_000);

            Assert.Contains(SameBytes, Refusal(() => budget.Spend(1)), StringComparison.Ordinal);
        }

        // ------------------------------------------------------------ fields that share a signature

        [Fact]
        public void FieldsThatNameOneSignature_Should_ShareItsCheck()
        {
            const int others = 99;

            // the signer gives its signature the next free object number, and the other fields name that number already
            var fields = Enumerable.Range(0, others).Select(i => $"<< /FT /Sig /T (f{i}) /V {5 + others} 0 R >>").ToArray();
            var pdf = new MicrosoftPdfSigner().Sign(
                TestPdf.Create(catalogExtras: $"/AcroForm << /Fields [{string.Join(' ', Enumerable.Range(5, others).Select(i => $"{i} 0 R"))}] >>", extraObjects: fields),
                new PdfSigningOptions { Certificate = TestCertificates.Rsa });

            var counting = new CountingSignatureValidator();

            Assert.Equal(others + 1, counting.Validate(pdf, TestPdf.IntegrityOnly).Count);
            Assert.Equal(1, counting.Checks);

            foreach (var validator in PdfSignatures.Validators())
            {
                var results = validator.Validate(pdf, TestPdf.IntegrityOnly);

                Assert.Equal(others + 1, results.Count);
                Assert.Equal(others + 1, results.Select(x => x.FieldName).Distinct().Count());
                Assert.All(results, x => Assert.True(x.IsValid, string.Join("; ", x.Errors)));

                // a caller can dispose the certificate of one result and still read the next one
                results[0].SignerCertificate!.Dispose();

                Assert.All(results.Skip(1), x => Assert.Equal(TestCertificates.Rsa.Thumbprint, x.SignerCertificate!.Thumbprint));
            }
        }

        [Fact]
        public void TheCheckOfOneSignature_Should_NotAnswerForAnother()
        {
            // the ranges differ in the gap or in the length of the tail, and each of them is in two fields
            (int, int)[] differences = [(0, 0), (0, 1), (1, 0), (1, 1)];
            var structure = new SignedDataForge(TestCertificates.Rsa).Create([1]);
            var pdf = SignatureFieldsPdf.Create(8, [structure, structure], 100, (i, gaps, length) =>
            {
                var (gap, shorter) = differences[i % 4];

                return (gaps[gap].Start, gaps[gap].End, length - gaps[gap].End - shorter);
            });

            var validator = new CountingSignatureValidator();

            Assert.Equal(8, validator.Validate(pdf, TestPdf.IntegrityOnly).Count);
            Assert.Equal(4, validator.Checks);
        }

        // ------------------------------------------------------------ the keys

        /// <summary>Certificates with RSA keys of 8192 bits that are not primes, so that no library spends time on them.</summary>
        private static byte[] CertificateWithLargeKey(int i, bool timestamping = false) =>
            CmsForge.CertificateWithKey(TestCertificates.Rsa, HostileKeys.Rsa(8192, 17 + i), timestamping);

        [Theory]
        [InlineData(13, 13, false)]
        [InlineData(14, 14, true)]
        [InlineData(100, 1, false)] // the key of a certificate counts once
        public void TheRsaKeysOfADocument_Should_HaveALimitTogether(int fields, int certificates, bool refused)
        {
            var genuine = new SignedDataForge(TestCertificates.Rsa).Create([1]);
            var structures = Enumerable.Range(0, certificates).Select(i => CmsForge.WithCertificate(genuine, CertificateWithLargeKey(i))).ToList();
            var pdf = SignatureFieldsPdf.Create(fields, structures, 200, (i, gaps, _) => (gaps[i % certificates].Start, gaps[i % certificates].End, i));

            foreach (var validator in PdfSignatures.Validators())
            {
                if (refused)
                {
                    Assert.Contains(TooManyKeys, Refusal(() => validator.Validate(pdf, TestPdf.IntegrityOnly)), StringComparison.Ordinal);
                }
                else
                {
                    Assert.Equal(fields, validator.Validate(pdf, TestPdf.IntegrityOnly).Count);
                }
            }
        }

        [Theory]
        [InlineData(13, false)]
        [InlineData(14, true)]
        public void TheKeysOfTimestampAuthorities_Should_CountToo(int signatures, bool refused)
        {
            using var authority = TestCertificates.CreateTimestampAuthority("CN=Authority");

            var pdf = TestPdf.Create();

            for (var i = 0; i < signatures; i++)
            {
                var certificate = CertificateWithLargeKey(i, timestamping: true);
                var client = new ClientWithTokens(() => CmsForge.TimestampToken(authority, [1], PdfSigningAttributes.Sha256Oid, PdfSigningAttributes.Sha256Oid, DateTimeOffset.UtcNow, certificate));

                pdf = new MicrosoftPdfSigner().Sign(pdf, new PdfSigningOptions { Certificate = TestCertificates.Ecdsa, TimestampClient = client });
            }

            foreach (var validator in PdfSignatures.Validators())
            {
                if (refused)
                {
                    Assert.Contains(TooManyKeys, Refusal(() => validator.Validate(pdf, TestPdf.IntegrityOnly)), StringComparison.Ordinal);
                }
                else
                {
                    Assert.All(validator.Validate(pdf, TestPdf.IntegrityOnly), x => Assert.False(x.Timestamp!.IsValid));
                }
            }
        }

        [Fact]
        public void AHundredSignersWithKeysOf4096Bits_Should_BeWithinTheLimit()
        {
            var budget = new PdfSignatureBudget(0);

            // and the keys of two time-stamp authorities
            for (var i = 0; i < PdfLimits.MaxSignatures + 2; i++)
            {
                budget.AddRsaKey(4096);
            }

            // each signature and each token: one check with such a key, and a structure of 10 KB with 100 elements
            for (var i = 0; i < 2 * PdfLimits.MaxSignatures; i++)
            {
                budget.Spend(PdfSignatureBudget.VerificationWork(4096, 17) + 10_000 * PdfLimits.WorkPerCmsByte + 100 * PdfLimits.WorkPerCmsPart);
            }
        }

        [Theory]
        [InlineData(20, false)]
        [InlineData(40, true)]
        public void EachCheckWithALargeExponent_Should_CountForTheDocument(int fields, bool refused)
        {
            // one certificate, so its key counts once; a check with it takes Bouncy Castle 20 ms, where the usual exponent takes 7 ms
            var genuine = new SignedDataForge(TestCertificates.Rsa).Create([1]);
            var structure = CmsForge.WithCertificate(genuine, CmsForge.CertificateWithKey(TestCertificates.Rsa, HostileKeys.Rsa(8192, 256)));
            var pdf = SignatureFieldsPdf.Create(fields, [structure], 200, (i, gaps, _) => (gaps[0].Start, gaps[0].End, i));

            foreach (var validator in PdfSignatures.Validators())
            {
                if (refused)
                {
                    Assert.Contains(SameBytes, Refusal(() => validator.Validate(pdf, TestPdf.IntegrityOnly)), StringComparison.Ordinal);
                }
                else
                {
                    Assert.Equal(fields, validator.Validate(pdf, TestPdf.IntegrityOnly).Count);
                }
            }
        }

        [Fact]
        public void RsaBits_Should_ReadTheSizeOfAnRsaKeyOnly()
        {
            static (int, int) Bits(byte[] key) => PublicKeyBounds.RsaBits(X509CertificateLoader.LoadCertificate(CmsForge.CertificateWithKey(TestCertificates.Rsa, key)));

            Assert.Equal((2048, 17), PublicKeyBounds.RsaBits(TestCertificates.Rsa));
            Assert.Equal((4097, 18), Bits(HostileKeys.Rsa(4097, 18)));
            Assert.Equal((4097, 17), Bits(HostileKeys.Rsa(4097, 17, HostileKeys.RsaPssOid)));
            Assert.Equal((0, 0), PublicKeyBounds.RsaBits(TestCertificates.Ecdsa));
            Assert.Equal((0, 0), Bits(HostileKeys.Dsa(2048, 256)));
        }
    }
}
