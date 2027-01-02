using System.Diagnostics;
using System.Formats.Asn1;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.RegularExpressions;
using DevOnBike.Heimdall.Exceptions;
using DevOnBike.Heimdall.PdfSigning;
using DevOnBike.Heimdall.PdfSigning.Abstractions;

namespace DevOnBike.Security.Tests.PdfSigning
{
    /// <summary>
    /// PAdES-B-T: RFC 3161 signature timestamps through an in-process authority. Several tests here are about a
    /// deadline, so the class does not run together with other classes (<see cref="TimingSensitiveCollection"/>).
    /// </summary>
    [Collection(TimingSensitiveCollection.Name)]
    public sealed partial class PdfTimestampTests
    {
        private const string TimestampAttribute = "1.2.840.113549.1.9.16.2.14";
        private static readonly Uri Authority = new("https://tsa.example.test/tsr");

        public static TheoryData<IPdfSigner, bool, IPdfSignatureValidator> Combinations()
        {
            var data = new TheoryData<IPdfSigner, bool, IPdfSignatureValidator>();

            foreach (var signer in new IPdfSigner[] { new MicrosoftPdfSigner(), new BouncyCastlePdfSigner() })
            {
                foreach (var bouncyCastleClient in new[] { false, true })
                {
                    foreach (var validator in new IPdfSignatureValidator[] { new MicrosoftPdfSignatureValidator(), new BouncyCastlePdfSignatureValidator() })
                    {
                        data.Add(signer, bouncyCastleClient, validator);
                    }
                }
            }

            return data;
        }

        public static TheoryData<bool> Clients() => new() { false, true };

        public static TheoryData<IPdfSignatureValidator> Validators() =>
            new() { new MicrosoftPdfSignatureValidator(), new BouncyCastlePdfSignatureValidator() };

        private static ITimestampClient CreateClient(bool bouncyCastle, FakeTimestampAuthority authority, string policy = null, TimeSpan? timeout = null) => bouncyCastle
            ? new BouncyCastleTimestampClient(Authority, authority.CreateClient()) { PolicyOid = policy, RequestTimeout = timeout ?? TimeSpan.FromSeconds(30) }
            : new MicrosoftTimestampClient(Authority, authority.CreateClient()) { PolicyOid = policy, RequestTimeout = timeout ?? TimeSpan.FromSeconds(30) };

        private static PdfSigningOptions Options(ITimestampClient client = null, PdfSignatureFormat format = PdfSignatureFormat.Pkcs7Detached) => new()
        {
            Certificate = TestCertificates.Rsa,
            SigningTime = new DateTimeOffset(2026, 1, 2, 3, 4, 5, TimeSpan.Zero),
            TimestampClient = client,
            Format = format
        };

        private static FakeTimestampAuthority NewAuthority() => new();

        [Theory]
        [MemberData(nameof(Combinations))]
        public void Sign_Should_EmbedValidTimestamp(IPdfSigner signer, bool bouncyCastleClient, IPdfSignatureValidator validator)
        {
            var authority = NewAuthority();

            var signed = signer.Sign(TestPdf.Create(), Options(CreateClient(bouncyCastleClient, authority)));

            var result = Assert.Single(validator.Validate(signed, TestPdf.IntegrityOnly));

            Assert.True(result.IsValid, string.Join("; ", result.Errors));
            Assert.NotNull(result.Timestamp);
            Assert.True(result.Timestamp.IsValid);
            Assert.Equal(authority.Time, result.Timestamp.Time);
            Assert.Equal(authority.Certificate.Thumbprint, result.Timestamp.Certificate.Thumbprint);
            Assert.Null(result.Timestamp.CertificateChainValid);

            // the authority was asked to stamp exactly the digest of this signature's value
            var request = Assert.Single(authority.Requests);

            Assert.Equal("2.16.840.1.101.3.4.2.1", request.MessageImprintAlgOid);
            Assert.True(request.CertReq);
            Assert.Equal(SHA256.HashData(ReadSignatureValue(signed)), request.GetMessageImprintDigest());
        }

        [Theory]
        [MemberData(nameof(Combinations))]
        public void Sign_Should_StoreTokenAsUnsignedAttribute_AndKeepOriginalBytes(IPdfSigner signer, bool bouncyCastleClient, IPdfSignatureValidator _)
        {
            var authority = NewAuthority();
            var original = TestPdf.Create();

            var signed = signer.Sign(original, Options(CreateClient(bouncyCastleClient, authority)));

            Assert.Equal(original, signed[..original.Length]);

            var cms = DecodeContents(signed);

            // the token rides in the (unsigned) attributes, so the signed attributes stay as without a timestamp
            Assert.Single(cms.SignerInfos[0].UnsignedAttributes);
            Assert.Equal(TimestampAttribute, cms.SignerInfos[0].UnsignedAttributes[0].Oid.Value);
        }

        [Theory]
        [MemberData(nameof(Validators))]
        public void Validate_Should_CheckTimestampAuthorityChain(IPdfSignatureValidator validator)
        {
            var authority = NewAuthority();
            var signed = new MicrosoftPdfSigner().Sign(TestPdf.Create(), Options(CreateClient(false, authority)));

            var signerRoot = X509CertificateLoader.LoadCertificate(TestCertificates.Rsa.RawData);
            var tsaRoot = X509CertificateLoader.LoadCertificate(authority.Certificate.RawData);

            var trustedBoth = Assert.Single(validator.Validate(signed, new PdfValidationOptions
            {
                ValidateCertificateChain = true,
                TrustedCertificates = new X509Certificate2Collection { signerRoot, tsaRoot }
            }));

            Assert.True(trustedBoth.IsValid, string.Join("; ", trustedBoth.Errors));
            Assert.True(trustedBoth.CertificateChainValid);
            Assert.True(trustedBoth.Timestamp.CertificateChainValid);

            var signerOnly = Assert.Single(validator.Validate(signed, new PdfValidationOptions
            {
                ValidateCertificateChain = true,
                TrustedCertificates = new X509Certificate2Collection { signerRoot }
            }));

            Assert.True(signerOnly.CertificateChainValid);
            Assert.False(signerOnly.Timestamp.CertificateChainValid);
            Assert.False(signerOnly.Timestamp.IsValid);
            Assert.False(signerOnly.IsValid);
        }

        [Theory]
        [MemberData(nameof(Validators))]
        public void Validate_Should_RejectTimestampTakenFromAnotherSignature(IPdfSignatureValidator validator)
        {
            var authority = NewAuthority();
            var options = Options(CreateClient(false, authority));

            var victim = new MicrosoftPdfSigner().Sign(TestPdf.Create(), options);
            var donor = new MicrosoftPdfSigner().Sign(TestPdf.Create("/Rotate 90"), options);

            var forged = ReplaceTimestamp(victim, donor);

            var result = Assert.Single(validator.Validate(forged, TestPdf.IntegrityOnly));

            Assert.True(result.IntegrityValid);          // the signature itself is untouched
            Assert.NotNull(result.Timestamp);
            Assert.False(result.Timestamp.IsValid);      // but the token stamps a different signature
            Assert.False(result.IsValid);
        }

        [Theory]
        [MemberData(nameof(Validators))]
        public void Validate_Should_ReturnNoTimestamp_ForUnstampedSignature(IPdfSignatureValidator validator)
        {
            var signed = new MicrosoftPdfSigner().Sign(TestPdf.Create(), Options());

            Assert.Null(Assert.Single(validator.Validate(signed, TestPdf.IntegrityOnly)).Timestamp);
        }

        [Theory]
        [MemberData(nameof(Clients))]
        public void Client_Should_SendTheRequestedPolicyAndImprint(bool bouncyCastle)
        {
            var authority = NewAuthority();
            var client = CreateClient(bouncyCastle, authority, "1.2.3.4.5.6");
            var imprint = SHA384.HashData("document"u8);

            var token = client.GetTimestampToken(imprint, HashAlgorithmName.SHA384);

            var request = Assert.Single(authority.Requests);

            Assert.Equal("2.16.840.1.101.3.4.2.2", request.MessageImprintAlgOid);
            Assert.Equal(imprint, request.GetMessageImprintDigest());
            Assert.Equal("1.2.3.4.5.6", request.ReqPolicy);
            Assert.True(request.CertReq);
            Assert.NotNull(request.Nonce);
            Assert.True(Rfc3161TimestampToken.TryDecode(token, out _, out var consumed));
            Assert.Equal(token.Length, consumed);
        }

        [Theory]
        [MemberData(nameof(Clients))]
        public async Task Client_Should_WorkAsynchronously(bool bouncyCastle)
        {
            var authority = NewAuthority();
            var client = CreateClient(bouncyCastle, authority);

            var token = await client.GetTimestampTokenAsync(SHA256.HashData("x"u8), HashAlgorithmName.SHA256);

            Assert.True(Rfc3161TimestampToken.TryDecode(token, out var decoded, out _));
            Assert.Equal(authority.Time, decoded!.TokenInfo.Timestamp);
        }

        [Theory]
        [InlineData(false, FakeTimestampAuthority.Behavior.Reject)]
        [InlineData(true, FakeTimestampAuthority.Behavior.Reject)]
        [InlineData(false, FakeTimestampAuthority.Behavior.Garbage)]
        [InlineData(true, FakeTimestampAuthority.Behavior.Garbage)]
        [InlineData(false, FakeTimestampAuthority.Behavior.WrongNonce)]
        [InlineData(true, FakeTimestampAuthority.Behavior.WrongNonce)]
        [InlineData(false, FakeTimestampAuthority.Behavior.BadTokenSignature)]
        [InlineData(true, FakeTimestampAuthority.Behavior.BadTokenSignature)]
        public void Client_Should_RejectInvalidAnswers(bool bouncyCastle, FakeTimestampAuthority.Behavior behavior)
        {
            var authority = NewAuthority();

            authority.Mode = behavior;

            var client = CreateClient(bouncyCastle, authority);

            AssertRefused(bouncyCastle, () => client.GetTimestampToken(SHA256.HashData("x"u8), HashAlgorithmName.SHA256));
        }

        [Theory]
        [MemberData(nameof(Clients))]
        public async Task Client_Should_RefuseAnAnswerThatIsTooLarge(bool bouncyCastle)
        {
            var authority = NewAuthority();

            authority.Mutate = _ => new byte[4 * 1024 * 1024];

            var client = CreateClient(bouncyCastle, authority);
            var imprint = SHA256.HashData("x"u8);

            // the base class finds this, so both clients give the type of the library
            Assert.Throws<InvalidTimestampException>(() => client.GetTimestampToken(imprint, HashAlgorithmName.SHA256));
            await Assert.ThrowsAsync<InvalidTimestampException>(() => client.GetTimestampTokenAsync(imprint, HashAlgorithmName.SHA256));
        }

        // The Bouncy Castle client gives one type for each refused answer. The other client lets the exception of the
        // platform through, so there only the base type is a promise.
        private static void AssertRefused(bool bouncyCastle, Action request)
        {
            var error = Assert.ThrowsAny<CryptographicException>(request);

            Assert.Equal(bouncyCastle, error is InvalidTimestampException);
        }

        [Theory]
        [MemberData(nameof(Clients))]
        public async Task Client_Should_SurfaceServerErrors(bool bouncyCastle)
        {
            var authority = NewAuthority();

            authority.Mode = FakeTimestampAuthority.Behavior.ServerError;

            var client = CreateClient(bouncyCastle, authority);

            Assert.Throws<HttpRequestException>(() => client.GetTimestampToken(SHA256.HashData("x"u8), HashAlgorithmName.SHA256));
            await Assert.ThrowsAsync<HttpRequestException>(() => client.GetTimestampTokenAsync(SHA256.HashData("x"u8), HashAlgorithmName.SHA256));
        }

        [Fact]
        public void Client_Should_ValidateArguments()
        {
            var authority = NewAuthority();
            var client = CreateClient(false, authority);

            Assert.Throws<ArgumentException>(() => new MicrosoftTimestampClient(new Uri("ftp://tsa.example.test/")));
            Assert.Throws<ArgumentException>(() => new BouncyCastleTimestampClient(new Uri("/relative", UriKind.Relative)));
            Assert.Throws<ArgumentException>(() => client.GetTimestampToken(new byte[10], HashAlgorithmName.SHA256));
            Assert.Throws<ArgumentException>(() => client.GetTimestampToken(new byte[20], HashAlgorithmName.SHA1));
            Assert.Throws<ArgumentNullException>(() => client.GetTimestampToken(null!, HashAlgorithmName.SHA256));
        }

        [Theory]
        [MemberData(nameof(Combinations))]
        public async Task SignAsync_Should_EmbedValidTimestamp(IPdfSigner signer, bool bouncyCastleClient, IPdfSignatureValidator validator)
        {
            var authority = NewAuthority();

            var signed = await signer.SignAsync(TestPdf.Create(), Options(CreateClient(bouncyCastleClient, authority)));

            var result = Assert.Single(validator.Validate(signed, TestPdf.IntegrityOnly));

            Assert.True(result.IsValid, string.Join("; ", result.Errors));
            Assert.True(result.Timestamp!.IsValid);
        }

        [Theory]
        [MemberData(nameof(Combinations))]
        public void Sign_Should_WriteCadesSubFilter_WhenRequested(IPdfSigner signer, bool bouncyCastleClient, IPdfSignatureValidator validator)
        {
            var authority = NewAuthority();

            var signed = signer.Sign(TestPdf.Create(), Options(CreateClient(bouncyCastleClient, authority), PdfSignatureFormat.CadesDetached));

            var result = Assert.Single(validator.Validate(signed, TestPdf.IntegrityOnly));

            Assert.Equal("/ETSI.CAdES.detached", result.SubFilter);
            Assert.True(result.IsValid, string.Join("; ", result.Errors));
            Assert.True(result.Timestamp!.IsValid);
        }

        [Theory]
        [MemberData(nameof(Validators))]
        public void Sign_Should_StampEachSignatureOfAMultiSignedDocument(IPdfSignatureValidator validator)
        {
            var authority = NewAuthority();
            var options = Options(CreateClient(true, authority));

            var signed = new BouncyCastlePdfSigner().Sign(new MicrosoftPdfSigner().Sign(TestPdf.Create(), options), options);

            var results = validator.Validate(signed, TestPdf.IntegrityOnly);

            Assert.Equal(2, results.Count);
            Assert.All(results, r => Assert.True(r.IsValid && r.Timestamp!.IsValid));
            Assert.Equal(2, authority.Requests.Count);
        }

        [Theory]
        [MemberData(nameof(Clients))]
        public void Sign_Should_PropagateAuthorityFailure_AndNeverReturnAnUnstampedDocument(bool bouncyCastle)
        {
            var authority = NewAuthority();

            authority.Mode = FakeTimestampAuthority.Behavior.Reject;

            AssertRefused(bouncyCastle, () =>
                new MicrosoftPdfSigner().Sign(TestPdf.Create(), Options(CreateClient(bouncyCastle, authority))));
        }

        [Theory]
        [MemberData(nameof(Clients))]
        public void Sign_Should_ThrowWhenStampedSignatureDoesNotFit(bool bouncyCastle)
        {
            var authority = NewAuthority();
            var extra = new X509Certificate2Collection();

            for (var i = 0; i < 5; i++)
            {
                extra.Add(TestCertificates.CreateEcdsa($"CN=Extra {i}"));
            }

            var options = new PdfSigningOptions
            {
                Certificate = TestCertificates.Rsa,
                AdditionalCertificates = extra,
                TimestampClient = CreateClient(bouncyCastle, authority),
                SignatureSize = PdfSigningOptions.MinSignatureSize
            };

            Assert.Throws<PdfSignatureSizeException>(() => new MicrosoftPdfSigner().Sign(TestPdf.Create(), options));
        }

        // ---------------------------------------------------------------- the client checks the token it is given

        // A client that only compares fields of the answer with the request writes a token with a broken signature into the
        // document; the signer then hands out a file that every reader reports as invalid. Whatever a client returns must
        // be a token whose signature verifies, for this imprint, with the certificate inside it. The check here is made
        // again, apart from the client, with Bouncy Castle for both clients: it is the more tolerant reader of the two
        // (it compares the issuer name of the signer as RFC 5280 says, without regard to case, where the platform compares
        // bytes), so a token that fails here fails everywhere.
        [Theory]
        [MemberData(nameof(Clients))]
        public void Client_Should_ReturnOnlyTokensWhoseSignatureVerifies_WhateverDamageTheAnswerHas(bool bouncyCastle)
        {
            var certificate = TestCertificates.CreateTimestampAuthority("CN=Heimdall Test TSA");
            var imprint = SHA256.HashData("x"u8);
            var random = new Random(20270101);
            var refused = 0;

            for (var i = 0; i < 400; i++)
            {
                // a new authority each time: the generator behind it adds a status text to its answer at every request,
                // and damage to that growing text would be most of the damage, and harmless
                // the answer as it was sent, for the message of a failure: the key and the nonce are new in every run, so a
                // failure cannot be made again from the seed alone
                byte[] sent = null;

                var authority = new FakeTimestampAuthority(certificate)
                {
                    Mutate = answer =>
                    {
                        var damaged = (byte[])answer.Clone();

                        damaged[random.Next(damaged.Length)] ^= (byte)(1 << random.Next(8));
                        sent = damaged;

                        return damaged;
                    }
                };

                var client = CreateClient(bouncyCastle, authority);

                byte[] token;

                try
                {
                    token = client.GetTimestampToken(imprint, HashAlgorithmName.SHA256);
                }
                catch (CryptographicException)
                {
                    refused++;

                    continue;
                }
                catch (Exception exception)
                {
                    Assert.Fail($"Answer {i} raised {exception.GetType().Name} ({exception.Message}). The answer was {Convert.ToHexString(sent)}");

                    throw;
                }

                try
                {
                    var returned = new Org.BouncyCastle.Tsp.TimeStampToken(new Org.BouncyCastle.Cms.CmsSignedData(token));
                    var signedBy = Assert.Single(returned.GetCertificates().EnumerateMatches(returned.SignerID));

                    returned.Validate(signedBy);   // throws when the signature of the token does not verify

                    Assert.Equal(imprint, returned.TimeStampInfo.GetMessageImprintDigest());
                }
                catch (Exception exception)
                {
                    Assert.Fail($"Answer {i} gave a token that does not verify: {exception.GetType().Name} ({exception.Message}). The answer was {Convert.ToHexString(sent)}");

                    throw;
                }
            }

            // most of an answer is the signed content, the signature and the certificate: most damage must be refused
            // (about 390 of 400; the rest hits bytes that nothing depends on, such as the status text)
            Assert.True(refused > 340, $"only {refused} of 400 damaged answers were refused");
        }

        // Two answers that Bouncy Castle alone reads without complaint or refuses with an exception of its own:
        // a token whose outer content type is not SignedData (read by position, the type not looked at), and a certificate
        // whose version has a primitive tag (InvalidOperationException from the parser, found by the random damage above).
        // A caller is promised CryptographicException.
        [Theory]
        [InlineData(false, "content type")]
        [InlineData(true, "content type")]
        [InlineData(false, "certificate version")]
        [InlineData(true, "certificate version")]
        public void Client_Should_RefuseAMalformedToken_WithTheDocumentedException(bool bouncyCastle, string damage)
        {
            var authority = NewAuthority();

            authority.Mutate = answer =>
            {
                if (damage == "content type")
                {
                    // id-signedData (1.2.840.113549.1.7.2) becomes id-envelopedData (1.2.840.113549.1.7.3)
                    var at = answer.AsSpan().IndexOf(new byte[] { 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02 });

                    Assert.True(at > 0);
                    answer[at + 10] = 0x03;
                }
                else
                {
                    // Certificate: 30 82 LL LL, TBSCertificate: 30 82 LL LL, then version [0] EXPLICIT: A0 03 02 01 02
                    var at = answer.AsSpan().IndexOf(authority.Certificate.RawData);

                    Assert.True(at > 0);
                    Assert.Equal(0xA0, answer[at + 8]);
                    answer[at + 8] = 0x80;
                }

                return answer;
            };

            var client = CreateClient(bouncyCastle, authority);

            AssertRefused(bouncyCastle, () => client.GetTimestampToken(SHA256.HashData("x"u8), HashAlgorithmName.SHA256));
        }

        // ---------------------------------------------------------------- the client does not wait for ever

        // The timeout of an HttpClient ends when the headers have arrived. An authority that sends headers and then a body
        // that never ends (or nothing at all) must not block the signing call for good.
        [Theory]
        [InlineData(false, FakeTimestampAuthority.Behavior.StallingBody)]
        [InlineData(true, FakeTimestampAuthority.Behavior.StallingBody)]
        [InlineData(false, FakeTimestampAuthority.Behavior.NoAnswer)]
        [InlineData(true, FakeTimestampAuthority.Behavior.NoAnswer)]
        public async Task Client_Should_GiveUp_WhenTheAuthorityDoesNotAnswerWithinTheRequestTimeout(bool bouncyCastle, FakeTimestampAuthority.Behavior behavior)
        {
            var authority = NewAuthority();

            authority.Mode = behavior;

            var client = CreateClient(bouncyCastle, authority, timeout: TimeSpan.FromMilliseconds(300));
            var imprint = SHA256.HashData("x"u8);
            // the limit is 300 ms; five seconds is room for a machine under load and far below the 20 s of the safety net
            var bound = TimeSpan.FromSeconds(5);
            var stopwatch = Stopwatch.StartNew();

            var synchronous = Assert.Throws<TimestampTimeoutException>(() => client.GetTimestampToken(imprint, HashAlgorithmName.SHA256));

            Assert.True(stopwatch.Elapsed < bound, $"the synchronous call took {stopwatch.Elapsed}");
            Assert.IsType<TimeoutException>(synchronous.InnerException);
            Assert.False(authority.LastStallingBody?.GaveUp ?? false, "nobody stopped the synchronous read");

            stopwatch.Restart();

            var asynchronous = await Assert.ThrowsAsync<TimestampTimeoutException>(() => client.GetTimestampTokenAsync(imprint, HashAlgorithmName.SHA256));

            Assert.True(stopwatch.Elapsed < bound, $"the asynchronous call took {stopwatch.Elapsed}");
            Assert.IsType<TimeoutException>(asynchronous.InnerException);
            Assert.False(authority.LastStallingBody?.GaveUp ?? false, "nobody stopped the asynchronous read");
        }

        [Theory]
        [MemberData(nameof(Clients))]
        public void Sign_Should_GiveUp_WhenTheAuthorityDoesNotFinishItsAnswer(bool bouncyCastle)
        {
            var authority = NewAuthority();

            authority.Mode = FakeTimestampAuthority.Behavior.StallingBody;

            var options = Options(CreateClient(bouncyCastle, authority, timeout: TimeSpan.FromMilliseconds(300)));

            Assert.Throws<TimestampTimeoutException>(() => new MicrosoftPdfSigner().Sign(TestPdf.Create(), options));
            Assert.False(authority.LastStallingBody.GaveUp);
        }

        [Theory]
        [MemberData(nameof(Clients))]
        public async Task Client_Should_ReportACancellationByTheCaller_AsACancellationAndNotAsATimeout(bool bouncyCastle)
        {
            var authority = NewAuthority();

            authority.Mode = FakeTimestampAuthority.Behavior.StallingBody;

            var client = CreateClient(bouncyCastle, authority);

            using var caller = new CancellationTokenSource(TimeSpan.FromMilliseconds(200));

            var exception = await Assert.ThrowsAnyAsync<OperationCanceledException>(
                () => client.GetTimestampTokenAsync(SHA256.HashData("x"u8), HashAlgorithmName.SHA256, caller.Token));

            Assert.IsNotType<TimeoutException>(exception.InnerException);
        }

        [Fact]
        public void Client_Should_ValidateItsRequestTimeout()
        {
            Assert.Equal(TimeSpan.FromSeconds(30), new MicrosoftTimestampClient(Authority).RequestTimeout);
            Assert.Equal(TimeSpan.FromSeconds(30), new BouncyCastleTimestampClient(Authority).RequestTimeout);
            Assert.Equal(Timeout.InfiniteTimeSpan, new MicrosoftTimestampClient(Authority) { RequestTimeout = Timeout.InfiniteTimeSpan }.RequestTimeout);

            Assert.Throws<ArgumentOutOfRangeException>(() => new MicrosoftTimestampClient(Authority) { RequestTimeout = TimeSpan.Zero });
            Assert.Throws<ArgumentOutOfRangeException>(() => new BouncyCastleTimestampClient(Authority) { RequestTimeout = TimeSpan.FromSeconds(-5) });
            Assert.Throws<ArgumentOutOfRangeException>(() => new BouncyCastleTimestampClient(Authority) { RequestTimeout = TimeSpan.FromDays(30) });
        }

        // ---------------------------------------------------------------- a time stamp moves the time of the signer's check

        private static X509Certificate2 PublicPart(X509Certificate2 certificate) => X509CertificateLoader.LoadCertificate(certificate.RawData);

        private static DateTimeOffset WholeSeconds(DateTimeOffset time) => new(time.Ticks / TimeSpan.TicksPerSecond * TimeSpan.TicksPerSecond, TimeSpan.Zero);

        private static byte[] SignWith(X509Certificate2 certificate, FakeTimestampAuthority authority = null) =>
            new MicrosoftPdfSigner().Sign(TestPdf.Create(), new PdfSigningOptions
            {
                Certificate = certificate,
                TimestampClient = authority is null ? null : CreateClient(true, authority)
            });

        // The key of a certification authority that expired a year ago, and that a caller still lists as a trust anchor, makes
        // today a signer certificate and a time-stamp certificate, both dated inside the authority's life, and a token that
        // states a time two years ago. The validator checked the time-stamp authority at the time its own token states, found
        // it valid, moved the check of the signer to that time, and reported a signature made today as valid.
        [Theory]
        [MemberData(nameof(Validators))]
        public void Validate_Should_NotLetABackDatedTimestamp_MakeAnExpiredSignerValid(IPdfSignatureValidator validator)
        {
            var now = DateTimeOffset.UtcNow;
            var authorityOfThePast = TestCertificates.CreateSelfSigned("CN=Retired CA", now.AddYears(-10), now.AddYears(-1), TestCertificates.AuthorityExtensions);

            var signer = TestCertificates.CreateIssued(authorityOfThePast, "CN=Forged Employee", now.AddYears(-3), now.AddYears(-1).AddDays(-1),
                request => request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.NonRepudiation, true)));

            var stamper = TestCertificates.CreateIssued(authorityOfThePast, "CN=Forged TSA", now.AddYears(-3), now.AddYears(-1).AddDays(-1),
                TestCertificates.TimestampAuthorityExtensions);

            var options = new PdfValidationOptions { TrustedCertificates = [PublicPart(authorityOfThePast)] };

            // control: without a time stamp the signer is simply expired
            Assert.False(Assert.Single(validator.Validate(SignWith(signer), options)).IsValid);

            var stamped = SignWith(signer, new FakeTimestampAuthority(stamper, WholeSeconds(now.AddYears(-2))));
            var result = Assert.Single(validator.Validate(stamped, options));

            Assert.True(result.IntegrityValid, string.Join("; ", result.Errors));
            Assert.False(result.IsValid, "a back-dated time stamp made an expired signer valid");
            Assert.False(result.Timestamp.CertificateChainValid);
            Assert.False(result.Timestamp.IsValid);

            // the caller, not the document, may name another time: then both chains are checked at that time
            var atThatTime = new PdfValidationOptions { TrustedCertificates = [PublicPart(authorityOfThePast)], VerificationTime = now.AddYears(-2) };
            var then = Assert.Single(validator.Validate(stamped, atThatTime));

            Assert.True(then.IsValid, string.Join("; ", then.Errors));
        }

        // The same with no certification authority at all: a self-signed signer certificate that a caller pinned and that has
        // expired. Its own key issues the time-stamp certificate.
        [Theory]
        [MemberData(nameof(Validators))]
        public void Validate_Should_NotLetAnExpiredPinnedSigner_VouchForItsOwnTime(IPdfSignatureValidator validator)
        {
            var now = DateTimeOffset.UtcNow;
            // the certificate may issue others, or OpenSSL refuses the chain of the home-made authority for that reason and
            // the test shows nothing about time
            var signer = TestCertificates.CreateSelfSigned("CN=Expired Partner", now.AddYears(-3), now.AddYears(-1), request =>
            {
                request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
                request.CertificateExtensions.Add(new X509KeyUsageExtension(
                    X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.NonRepudiation | X509KeyUsageFlags.KeyCertSign, true));
            });
            var stamper = TestCertificates.CreateIssued(signer, "CN=Home-made TSA", now.AddYears(-3).AddDays(1), now.AddYears(-1).AddDays(-1),
                TestCertificates.TimestampAuthorityExtensions);

            var options = new PdfValidationOptions { TrustedCertificates = [PublicPart(signer)] };

            Assert.False(Assert.Single(validator.Validate(SignWith(signer), options)).IsValid);

            var stamped = SignWith(signer, new FakeTimestampAuthority(stamper, WholeSeconds(now.AddYears(-2))));
            var result = Assert.Single(validator.Validate(stamped, options));

            Assert.True(result.IntegrityValid, string.Join("; ", result.Errors));
            Assert.False(result.IsValid, "a back-dated time stamp made an expired signer valid");
            Assert.False(result.Timestamp.IsValid);

            // control: the time is the only thing wrong with this document
            var atThatTime = new PdfValidationOptions { TrustedCertificates = [PublicPart(signer)], VerificationTime = now.AddYears(-2) };
            var then = Assert.Single(validator.Validate(stamped, atThatTime));

            Assert.True(then.IsValid, string.Join("; ", then.Errors));
        }

        // What a time stamp is for, and what the fixes above must not take away: a certificate that has expired, a token of
        // an authority that is trusted today, and a token time inside the life of the certificate. The signature is valid.
        [Theory]
        [MemberData(nameof(Validators))]
        public void Validate_Should_LetAValidTimestamp_MoveTheCheckOfTheSignerToItsTime(IPdfSignatureValidator validator)
        {
            var now = DateTimeOffset.UtcNow;
            var signer = TestCertificates.CreateSelfSigned("CN=Expired Last Week", now.AddDays(-60), now.AddDays(-7));
            var authority = TestCertificates.CreateSelfSigned("CN=Long-lived TSA", now.AddDays(-90), now.AddDays(90), TestCertificates.TimestampAuthorityExtensions);
            var options = new PdfValidationOptions { TrustedCertificates = [PublicPart(signer), PublicPart(authority)] };

            // control: without a time stamp the signer is expired
            var bare = Assert.Single(validator.Validate(SignWith(signer), options));

            Assert.False(bare.IsValid);
            Assert.False(bare.CertificateChainValid);

            var stamped = SignWith(signer, new FakeTimestampAuthority(authority, WholeSeconds(now.AddDays(-30))));
            var result = Assert.Single(validator.Validate(stamped, options));

            Assert.True(result.Timestamp.IsValid, result.Timestamp.Error);
            Assert.True(result.CertificateChainValid, string.Join("; ", result.Errors));
            Assert.True(result.IsValid, string.Join("; ", result.Errors));
        }

        // With one set of anchors, whatever the certification authority of the signers issues is also an acceptable time-stamp
        // authority. A caller who names the time-stamp authorities keeps the two apart.
        [Theory]
        [MemberData(nameof(Validators))]
        public void Validate_Should_KeepTheAnchorsOfSignersAndOfTimestampsApart_WhenTheCallerGivesBoth(IPdfSignatureValidator validator)
        {
            var now = DateTimeOffset.UtcNow;
            var company = TestCertificates.CreateSelfSigned("CN=Company CA", now.AddDays(-30), now.AddDays(30), TestCertificates.AuthorityExtensions);

            var signer = TestCertificates.CreateIssued(company, "CN=Employee", now.AddDays(-10), now.AddDays(10),
                request => request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.NonRepudiation, true)));

            var stamperOfTheCompany = TestCertificates.CreateIssued(company, "CN=TSA made by the signers' CA", now.AddDays(-10), now.AddDays(10),
                TestCertificates.TimestampAuthorityExtensions);

            var independent = NewAuthority();

            var stampedByCompany = SignWith(signer, new FakeTimestampAuthority(stamperOfTheCompany));
            var stampedByIndependent = SignWith(signer, independent);

            var oneSet = new PdfValidationOptions { TrustedCertificates = [PublicPart(company)] };

            var apart = new PdfValidationOptions
            {
                TrustedCertificates = [PublicPart(company)],
                TrustedTimestampCertificates = [PublicPart(independent.Certificate)]
            };

            // one set: the company's own authority passes, a foreign one does not
            var shared = Assert.Single(validator.Validate(stampedByCompany, oneSet));

            Assert.True(shared.IsValid, string.Join("; ", shared.Errors));
            Assert.False(Assert.Single(validator.Validate(stampedByIndependent, oneSet)).IsValid);

            // two sets: only the named authority vouches for time...
            var refused = Assert.Single(validator.Validate(stampedByCompany, apart));

            Assert.False(refused.IsValid);
            Assert.True(refused.CertificateChainValid);
            Assert.False(refused.Timestamp.CertificateChainValid);

            var accepted = Assert.Single(validator.Validate(stampedByIndependent, apart));

            Assert.True(accepted.IsValid, string.Join("; ", accepted.Errors));
            Assert.True(accepted.Timestamp.CertificateChainValid);

            // ...and an anchor for time stamps is not an anchor for signers
            var swapped = new PdfValidationOptions
            {
                TrustedCertificates = [PublicPart(independent.Certificate)],
                TrustedTimestampCertificates = [PublicPart(company)]
            };

            var signerNotTrusted = Assert.Single(validator.Validate(stampedByCompany, swapped));

            Assert.False(signerNotTrusted.IsValid);
            Assert.False(signerNotTrusted.CertificateChainValid);
            Assert.True(signerNotTrusted.Timestamp.CertificateChainValid);
        }

        // ---------------------------------------------------------------- a key that costs the reader much

        public static TheoryData<string, bool> CostlyKeysAndClients()
        {
            var data = new TheoryData<string, bool>();

            foreach (var name in HostileInputTests.CostlyKeyNames)
            {
                data.Add(name, false);
                data.Add(name, true);
            }

            return data;
        }

        // The authority chooses the key in the certificate of its token. Since the clients verify the token, the Bouncy
        // Castle client gave that key to the library: 4.5 seconds for one answer of 5 KB, outside the deadline of the
        // request. Both clients now read the type and the size first (the key below cannot verify the token, so a client
        // that verifies first reports another error).
        [Theory]
        [MemberData(nameof(CostlyKeysAndClients))]
        public void Client_Should_RefuseAnAnswerWhoseAuthorityKeyCostsMuch_BeforeItVerifiesTheToken(string key, bool bouncyCastle)
        {
            var authority = TestCertificates.CreateTimestampAuthority("CN=Costly Key TSA");
            var presented = CmsForge.CertificateWithKey(authority, HostileInputTests.CostlyKey(key), timestamping: true);
            var imprint = SHA256.HashData("signature value"u8);

            using var loaded = X509CertificateLoader.LoadCertificate(presented);

            var expected = PublicKeyBounds.Error(loaded, "The time-stamping authority's");

            Assert.NotNull(expected);

            // control: the same authority with its own certificate
            Assert.NotEmpty(CreateClient(bouncyCastle, new FakeTimestampAuthority(authority)).GetTimestampToken(imprint, HashAlgorithmName.SHA256));

            var client = CreateClient(bouncyCastle, new FakeTimestampAuthority(authority, presentedCertificate: presented));
            var error = Assert.Throws<InvalidTimestampException>(() => client.GetTimestampToken(imprint, HashAlgorithmName.SHA256));

            Assert.Equal($"Invalid answer from the time-stamping authority: {expected}", error.Message);
        }

        // The same inside a document: the token is an unsigned attribute, so whoever passes the document on chooses it.
        [Theory]
        [MemberData(nameof(Validators))]
        public void Validate_Should_RefuseTheKeyOfATimestampAuthority_BeforeACmsLibraryGetsIt(IPdfSignatureValidator validator)
        {
            var now = WholeSeconds(DateTimeOffset.UtcNow);
            var signer = TestCertificates.Rsa;
            var authority = TestCertificates.CreateTimestampAuthority("CN=Costly Key TSA");
            var stamped = new MicrosoftPdfSigner().Sign(TestPdf.Create(), new PdfSigningOptions
            {
                Certificate = signer,
                SignatureSize = 32768,
                TimestampClient = CreateClient(true, new FakeTimestampAuthority(authority))
            });

            var lenient = new PdfValidationOptions { TrustedCertificates = [PublicPart(signer), PublicPart(authority)], AllowWeakAlgorithms = true };

            // control: a hand-made token with the authority's own certificate
            var control = Assert.Single(validator.Validate(WithToken(stamped, value => CmsForge.TimestampToken(authority, value, Sha256, Sha256, now)), lenient));

            Assert.True(control.Timestamp.IsValid, control.Timestamp.Error);

            foreach (var key in HostileInputTests.CostlyKeyNames)
            {
                var presented = CmsForge.CertificateWithKey(authority, HostileInputTests.CostlyKey(key), timestamping: true);

                using var loaded = X509CertificateLoader.LoadCertificate(presented);

                var expected = PublicKeyBounds.Error(loaded, "The timestamp authority's");
                var forged = WithToken(stamped, value => CmsForge.TimestampToken(authority, value, Sha256, Sha256, now, presented));
                var result = Assert.Single(validator.Validate(forged, lenient));

                Assert.NotNull(expected);
                Assert.NotNull(result.Timestamp);
                Assert.False(result.Timestamp.IsValid);
                Assert.Equal(expected, result.Timestamp.Error);

                // the signature of the document itself is genuine; the refused time stamp makes the result invalid
                Assert.True(result.IntegrityValid);
                Assert.False(result.IsValid);
                Assert.Contains($"The signature timestamp is invalid: {expected}", result.Errors);
            }
        }

        // ---------------------------------------------------------------- the policy also applies to the token

        private const string Sha1 = "1.3.14.3.2.26";
        private const string Sha256 = "2.16.840.1.101.3.4.2.1";

        // The token moves the time at which the signer is checked, but the weak-algorithm policy looked at the signature
        // only: a token signed with SHA-1, or by an authority with a key of 1024 bits, counted as much as any other.
        [Theory]
        [MemberData(nameof(Validators))]
        public void Validate_Should_HoldTheTimestampToThePolicyOfTheSignature(IPdfSignatureValidator validator)
        {
            var now = WholeSeconds(DateTimeOffset.UtcNow);
            var signer = TestCertificates.Rsa;
            var authority = TestCertificates.CreateTimestampAuthority("CN=Policy TSA");
            var smallAuthority = TestCertificates.CreateSelfSigned("CN=Small TSA", now.AddDays(-1), now.AddDays(30), TestCertificates.TimestampAuthorityExtensions, 1024);
            var stamped = SignWith(signer, new FakeTimestampAuthority(authority));

            var options = new PdfValidationOptions { TrustedCertificates = [PublicPart(signer), PublicPart(authority), PublicPart(smallAuthority)] };
            var lenient = new PdfValidationOptions { TrustedCertificates = options.TrustedCertificates, AllowWeakAlgorithms = true };

            PdfSignatureInfo Check(X509Certificate2 by, string imprint, string tokenDigest, PdfValidationOptions with) =>
                Assert.Single(validator.Validate(WithToken(stamped, value => CmsForge.TimestampToken(by, value, imprint, tokenDigest, now)), with));

            // control: the hand-made token is as good as the one of the fake authority
            var control = Check(authority, Sha256, Sha256, options);

            Assert.True(control.IsValid, string.Join("; ", control.Errors));

            var weakToken = Check(authority, Sha256, Sha1, options);

            Assert.False(weakToken.IsValid);
            Assert.False(weakToken.Timestamp.IsValid);
            Assert.Contains("SHA-1", weakToken.Timestamp.Error, StringComparison.Ordinal);

            var weakImprint = Check(authority, Sha1, Sha256, options);

            Assert.False(weakImprint.IsValid);
            Assert.False(weakImprint.Timestamp.IsValid);

            var smallKey = Check(smallAuthority, Sha256, Sha256, options);

            Assert.False(smallKey.IsValid);
            Assert.False(smallKey.Timestamp.IsValid);
            Assert.Contains("1024 bits", smallKey.Timestamp.Error, StringComparison.Ordinal);

            // the opt-out of the signature is also the opt-out of its token
            Assert.True(Check(authority, Sha256, Sha1, lenient).IsValid);
            Assert.True(Check(smallAuthority, Sha256, Sha256, lenient).IsValid);
        }

        // A certificate that is not valid yet, and a token of a trusted authority that states a time inside its future life:
        // the check of the signer moved to that time and the signature was valid today.
        [Theory]
        [MemberData(nameof(Validators))]
        public void Validate_Should_RefuseATimestampOfTheFuture(IPdfSignatureValidator validator)
        {
            var now = DateTimeOffset.UtcNow;
            var notYetValid = TestCertificates.CreateSelfSigned("CN=Not Yet Valid", now.AddDays(5), now.AddDays(20));
            var authority = TestCertificates.CreateTimestampAuthority("CN=Early TSA");
            var options = new PdfValidationOptions { TrustedCertificates = [PublicPart(notYetValid), PublicPart(authority)] };

            // control: without a time stamp the signer is simply not valid yet
            Assert.False(Assert.Single(validator.Validate(SignWith(notYetValid), options)).IsValid);

            var stamped = SignWith(notYetValid, new FakeTimestampAuthority(authority, WholeSeconds(now.AddDays(10))));
            var result = Assert.Single(validator.Validate(stamped, options));

            Assert.True(result.IntegrityValid, string.Join("; ", result.Errors));
            Assert.False(result.IsValid, "a time stamp of the future made a certificate valid before its time");
            Assert.False(result.Timestamp.IsValid);
            Assert.Contains("after the time of verification", result.Timestamp.Error, StringComparison.Ordinal);

            // the caller, not the document, may name that time
            var later = new PdfValidationOptions { TrustedCertificates = options.TrustedCertificates, VerificationTime = now.AddDays(11) };

            Assert.True(Assert.Single(validator.Validate(stamped, later)).IsValid);
        }

        // RFC 3161, 2.3: a time-stamping certificate has time stamping as its one extended key usage. The platform accepted a
        // certificate that may also sign code; Bouncy Castle did not, so the two validators gave two answers for one file.
        [Theory]
        [MemberData(nameof(Validators))]
        public void Validate_Should_RefuseATimestampAuthorityWithASecondKeyUsage(IPdfSignatureValidator validator)
        {
            var now = WholeSeconds(DateTimeOffset.UtcNow);
            var signer = TestCertificates.Rsa;
            var proper = TestCertificates.CreateTimestampAuthority("CN=Proper TSA");
            var twoUsages = TestCertificates.CreateSelfSigned("CN=Code And Time", now.AddDays(-1), now.AddDays(30), request =>
                request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid("1.3.6.1.5.5.7.3.8"), new Oid("1.3.6.1.5.5.7.3.3")], true)));

            var stamped = SignWith(signer, new FakeTimestampAuthority(proper));
            var options = new PdfValidationOptions { TrustedCertificates = [PublicPart(signer), PublicPart(proper), PublicPart(twoUsages)] };

            byte[] SignedBy(X509Certificate2 certificate) => WithToken(stamped, value =>
                CmsForge.ReSignTimestampToken(CmsForge.TimestampToken(proper, value, Sha256, Sha256, now), certificate));

            // control: a token that is signed again by hand with a proper certificate is valid
            var control = Assert.Single(validator.Validate(SignedBy(proper), options));

            Assert.True(control.IsValid, string.Join("; ", control.Errors));

            var result = Assert.Single(validator.Validate(SignedBy(twoUsages), options));

            Assert.False(result.IsValid);
            Assert.False(result.Timestamp.IsValid);
        }

        // The text of an error goes to a log, a page or an answer of the caller. Bouncy Castle puts a whole exception,
        // with its stack trace, into the message of another one (TimeStampToken.Validate does it for an exception of its
        // CMS code), and that message was the error of the time stamp. An error text is one line of bounded length.
        [Theory]
        [MemberData(nameof(Validators))]
        public void Validate_Should_ReportOneLine_ForATokenThatALibraryRefuses(IPdfSignatureValidator validator)
        {
            const string sha512 = "2.16.840.1.101.3.4.2.3";

            var now = WholeSeconds(DateTimeOffset.UtcNow);
            var signer = TestCertificates.Rsa;
            var authority = TestCertificates.CreateTimestampAuthority("CN=One Line TSA");
            var stamped = SignWith(signer, new FakeTimestampAuthority(authority));
            var options = new PdfValidationOptions { TrustedCertificates = [PublicPart(signer), PublicPart(authority)] };

            byte[] Genuine(byte[] value) => CmsForge.TimestampToken(authority, value, Sha256, Sha256, now);

            // control: the token that is signed again by hand is valid
            var control = Assert.Single(validator.Validate(WithToken(stamped, value => CmsForge.ReSignTimestampToken(Genuine(value), authority)), options));

            Assert.True(control.IsValid, string.Join("; ", control.Errors));

            // the signed attributes state SHA-512 for a signature that is made with SHA-256
            var result = Assert.Single(validator.Validate(
                WithToken(stamped, value => CmsForge.ReSignTimestampToken(Genuine(value), authority, protectedDigestOid: sha512)), options));

            AssertOneLineEach(result);

            if (validator is BouncyCastlePdfSignatureValidator)
            {
                // the case that put a stack trace into the text: Bouncy Castle refuses this token with an exception of its CMS code
                Assert.False(result.Timestamp.IsValid);
                Assert.StartsWith("CMS exception: ", result.Timestamp.Error, StringComparison.Ordinal);
                Assert.Contains("CMS Algorithm Protection check failed", result.Timestamp.Error, StringComparison.Ordinal);
            }

            // the same for tokens with random damage: whatever a library says about them is one line
            var random = new Random(20270102);
            var refused = 0;

            for (var round = 0; round < 150; round++)
            {
                var damaged = Assert.Single(validator.Validate(WithToken(stamped, value =>
                {
                    var token = Genuine(value);

                    // not the first four bytes: the helper that puts the token into the signature needs one whole value
                    for (var hit = random.Next(1, 4); hit > 0; hit--)
                    {
                        token[random.Next(4, token.Length)] = (byte)random.Next(256);
                    }

                    return token;
                }), options));

                AssertOneLineEach(damaged);

                if (damaged.Timestamp is { IsValid: false })
                {
                    refused++;
                }
            }

            // without tokens that the validator refused, the rounds above read no error text
            Assert.True(refused > 50, $"only {refused} of 150 damaged tokens were refused");
        }

        // The client puts what the library says about an answer into the message of its own exception. For the token
        // above that was five lines, four of them a stack trace; the library's exception is still the inner one.
        [Fact]
        public void BouncyCastleClient_Should_ReportOneLine_ForATokenThatTheLibraryRefuses()
        {
            const string sha512 = "2.16.840.1.101.3.4.2.3";

            var certificate = TestCertificates.CreateTimestampAuthority("CN=One Line Answer TSA");
            var imprint = SHA256.HashData("signature value"u8);

            // control: the answer with the token signed again by hand, and no other change, is accepted
            var control = new FakeTimestampAuthority(certificate) { Mutate = answer => CmsForge.WithToken(answer, token => CmsForge.ReSignTimestampToken(token, certificate)) };

            Assert.NotEmpty(CreateClient(true, control).GetTimestampToken(imprint, HashAlgorithmName.SHA256));

            var authority = new FakeTimestampAuthority(certificate)
            {
                Mutate = answer => CmsForge.WithToken(answer, token => CmsForge.ReSignTimestampToken(token, certificate, protectedDigestOid: sha512))
            };

            var error = Assert.Throws<InvalidTimestampException>(() => CreateClient(true, authority).GetTimestampToken(imprint, HashAlgorithmName.SHA256));

            Assert.StartsWith("Invalid answer from the time-stamping authority: CMS exception: ", error.Message, StringComparison.Ordinal);
            Assert.DoesNotContain(error.Message, char.IsControl);
            Assert.DoesNotContain("   at ", error.Message, StringComparison.Ordinal);
            Assert.NotNull(error.InnerException);
        }

        private static void AssertOneLineEach(PdfSignatureInfo result)
        {
            var texts = result.Errors.ToList();

            if (result.Timestamp?.Error is { } error)
            {
                texts.Add(error);
            }

            Assert.All(texts, text =>
            {
                Assert.DoesNotContain(text, char.IsControl);
                Assert.DoesNotContain("   at ", text, StringComparison.Ordinal);
                Assert.True(text.Length <= 600, $"an error text of {text.Length} characters: {text[..Math.Min(100, text.Length)]}");
            });
        }

        // ---------------------------------------------------------------- the deadline on a real connection

        // The in-process authority cannot show this: the handler of a real connection reads the rest of a response that was
        // closed under a read, for up to two seconds, on the same connection. The synchronous call then returned an answer
        // that was complete a second after the limit (or, with a chunked body, bytes that two readers had shared).
        [Theory]
        [MemberData(nameof(Clients))]
        public async Task Client_Should_RefuseAnAnswerThatIsCompleteOnlyAfterTheRequestTimeout_OnARealConnection(bool bouncyCastle)
        {
            var imprint = SHA256.HashData("x"u8);

            // control: the listener is a working authority when it does not wait
            await using (var prompt = new SlowLoopbackAuthority(TimeSpan.FromMilliseconds(50)))
            {
                using var http = new HttpClient();

                Assert.NotEmpty(await Task.Run(() => NewClient(prompt.Uri, http, TimeSpan.FromSeconds(30)).GetTimestampToken(imprint, HashAlgorithmName.SHA256)));
            }

            await using var late = new SlowLoopbackAuthority(TimeSpan.FromMilliseconds(1500));
            using var client = new HttpClient();

            var clock = Stopwatch.StartNew();
            var error = await Record.ExceptionAsync(() =>
                Task.Run(() => NewClient(late.Uri, client, TimeSpan.FromMilliseconds(300)).GetTimestampToken(imprint, HashAlgorithmName.SHA256)));

            var took = clock.Elapsed;

            Assert.True(error is TaskCanceledException { InnerException: TimeoutException }, $"{error}; {late.Timeline(took)}");
            Assert.True(took < TimeSpan.FromSeconds(10), late.Timeline(took));

            // A client of its own: the connection of the call above is one that the listener closes a few seconds after
            // its answer, and a request on it would end with an error of the connection, not with the deadline.
            using var second = new HttpClient();

            var asyncError = await Record.ExceptionAsync(() =>
                NewClient(late.Uri, second, TimeSpan.FromMilliseconds(300)).GetTimestampTokenAsync(imprint, HashAlgorithmName.SHA256));

            Assert.True(asyncError is TaskCanceledException { InnerException: TimeoutException }, $"{asyncError}; {late.Timeline(took)}");

            ITimestampClient NewClient(Uri uri, HttpClient http, TimeSpan timeout) => bouncyCastle
                ? new BouncyCastleTimestampClient(uri, http) { RequestTimeout = timeout }
                : new MicrosoftTimestampClient(uri, http) { RequestTimeout = timeout };
        }

        /// <summary>
        /// A time-stamping authority on a loopback socket that sends the headers and half of a correct answer at once and the
        /// other half after <paramref name="pause"/>.
        /// </summary>
        private sealed class SlowLoopbackAuthority : IAsyncDisposable
        {
            private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
            private readonly CancellationTokenSource _stop = new();
            private readonly FakeTimestampAuthority _authority = new();
            private readonly System.Collections.Concurrent.ConcurrentQueue<string> _events = new();
            private readonly Stopwatch _clock = Stopwatch.StartNew();
            private readonly TimeSpan _pause;
            private readonly Task _loop;

            public SlowLoopbackAuthority(TimeSpan pause)
            {
                _pause = pause;
                _listener.Start();
                Uri = new Uri($"http://127.0.0.1:{((IPEndPoint)_listener.LocalEndpoint).Port}/tsa");
                _loop = Task.Run(AcceptAsync);
            }

            public Uri Uri { get; }

            /// <summary>What the listener did and when, for the message of a failed assertion about time.</summary>
            public string Timeline(TimeSpan callTook) =>
                $"the call took {callTook.TotalMilliseconds:F0} ms; listener (ms since it started): {string.Join(", ", _events)}; now {_clock.ElapsedMilliseconds}";

            private void Note(string what) => _events.Enqueue($"{what} {_clock.ElapsedMilliseconds}");

            private async Task AcceptAsync()
            {
                try
                {
                    while (true)
                    {
                        var connection = await _listener.AcceptTcpClientAsync(_stop.Token);

                        Note("accepted");
                        _ = Task.Run(() => ServeAsync(connection));
                    }
                }
                catch (Exception exception) when (exception is OperationCanceledException or SocketException or ObjectDisposedException)
                {
                    // the test is over
                }
            }

            private async Task ServeAsync(TcpClient connection)
            {
                try
                {
                    using var owned = connection;

                    var stream = connection.GetStream();
                    var buffer = new byte[64 * 1024];
                    var total = 0;
                    int headEnd;
                    string head;

                    do
                    {
                        var read = await stream.ReadAsync(buffer.AsMemory(total), _stop.Token);

                        if (read <= 0)
                        {
                            return;
                        }

                        total += read;
                        head = Encoding.Latin1.GetString(buffer, 0, total);
                        headEnd = head.IndexOf("\r\n\r\n", StringComparison.Ordinal);
                    }
                    while (headEnd < 0);

                    var length = int.Parse(Regex.Match(head, @"Content-Length: (\d+)", RegexOptions.IgnoreCase).Groups[1].Value);

                    while (total < headEnd + 4 + length)
                    {
                        var read = await stream.ReadAsync(buffer.AsMemory(total), _stop.Token);

                        if (read <= 0)
                        {
                            return;
                        }

                        total += read;
                    }

                    using var invoker = new HttpMessageInvoker(_authority, disposeHandler: false);
                    using var request = new HttpRequestMessage(HttpMethod.Post, "http://tsa.invalid/")
                    {
                        Content = new ByteArrayContent(buffer, headEnd + 4, length)
                    };

                    request.Content.Headers.ContentType = new("application/timestamp-query");

                    using var response = await invoker.SendAsync(request, _stop.Token);

                    var answer = await response.Content.ReadAsByteArrayAsync(_stop.Token);
                    var half = answer.Length / 2;

                    await stream.WriteAsync(Encoding.Latin1.GetBytes(
                        $"HTTP/1.1 200 OK\r\nContent-Type: application/timestamp-reply\r\nContent-Length: {answer.Length}\r\n\r\n"), _stop.Token);
                    await stream.WriteAsync(answer.AsMemory(0, half), _stop.Token);
                    await stream.FlushAsync(_stop.Token);
                    Note("first half sent");
                    await Task.Delay(_pause, _stop.Token);
                    await stream.WriteAsync(answer.AsMemory(half), _stop.Token);
                    await stream.FlushAsync(_stop.Token);
                    Note("second half sent");
                    await Task.Delay(TimeSpan.FromSeconds(3), _stop.Token);
                    Note("closed");
                }
                catch (Exception exception) when (exception is OperationCanceledException or IOException or SocketException or ObjectDisposedException)
                {
                    // the client went away, or the test is over
                }
            }

            public async ValueTask DisposeAsync()
            {
                await _stop.CancelAsync();
                _listener.Stop();
                await _loop;
                _stop.Dispose();
                _authority.Dispose();
            }
        }

        /// <summary>Puts the token that <paramref name="createToken"/> makes over the signature value into <paramref name="stamped"/>.</summary>
        private static byte[] WithToken(byte[] stamped, Func<byte[], byte[]> createToken)
        {
            var forged = DecodeContents(stamped);
            var signer = forged.SignerInfos[0];
            var token = createToken(signer.GetSignature());

            signer.RemoveUnsignedAttribute(signer.UnsignedAttributes[0].Values[0]);
            signer.AddUnsignedAttribute(new AsnEncodedData(new Oid(TimestampAttribute), token));

            var hex = Convert.ToHexString(forged.Encode());
            var match = ByteRangeRegex().Match(Encoding.Latin1.GetString(stamped));
            var first = int.Parse(match.Groups[1].Value);
            var secondStart = int.Parse(match.Groups[2].Value);
            var room = secondStart - first - 2;

            Assert.True(hex.Length <= room);

            var result = (byte[])stamped.Clone();

            Encoding.ASCII.GetBytes(hex.PadRight(room, '0'), 0, room, result, first + 1);

            return result;
        }

        /// <summary>Decodes the CMS in the first signature's <c>/Contents</c>.</summary>
        private static SignedCms DecodeContents(byte[] pdf)
        {
            var match = ByteRangeRegex().Match(Encoding.Latin1.GetString(pdf));
            var first = int.Parse(match.Groups[1].Value);
            var secondStart = int.Parse(match.Groups[2].Value);
            var padded = Convert.FromHexString(Encoding.ASCII.GetString(pdf, first + 1, secondStart - first - 2));

            AsnDecoder.ReadEncodedValue(padded, AsnEncodingRules.BER, out _, out _, out var length);

            var cms = new SignedCms();

            cms.Decode(padded[..length]);

            return cms;
        }

        private static byte[] ReadSignatureValue(byte[] pdf) => DecodeContents(pdf).SignerInfos[0].GetSignature();

        /// <summary>Puts the timestamp token of <paramref name="donor"/> into the signature of <paramref name="victim"/>.</summary>
        private static byte[] ReplaceTimestamp(byte[] victim, byte[] donor)
        {
            var forged = DecodeContents(victim);
            var stolen = DecodeContents(donor).SignerInfos[0].UnsignedAttributes[0].Values[0];
            var signer = forged.SignerInfos[0];

            signer.RemoveUnsignedAttribute(signer.UnsignedAttributes[0].Values[0]);
            signer.AddUnsignedAttribute(new AsnEncodedData(new Oid(TimestampAttribute), stolen.RawData));

            var hex = Convert.ToHexString(forged.Encode());
            var match = ByteRangeRegex().Match(Encoding.Latin1.GetString(victim));
            var first = int.Parse(match.Groups[1].Value);
            var secondStart = int.Parse(match.Groups[2].Value);
            var room = secondStart - first - 2;

            Assert.True(hex.Length <= room);

            var result = (byte[])victim.Clone();

            Encoding.ASCII.GetBytes(hex.PadRight(room, '0'), 0, room, result, first + 1);

            return result;
        }

        [GeneratedRegex(@"/ByteRange \[0 (\d+) (\d+) (\d+)\]")]
        private static partial Regex ByteRangeRegex();
    }
}
