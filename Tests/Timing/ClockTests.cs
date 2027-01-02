using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.RegularExpressions;
using DevOnBike.Heimdall.PdfSigning;
using DevOnBike.Heimdall.PdfSigning.Abstractions;
using DevOnBike.Heimdall.Timing;
using DevOnBike.Security.Tests.PdfSigning;
using Microsoft.Extensions.Time.Testing;

namespace DevOnBike.Security.Tests.Timing
{
    /// <summary>
    /// <see cref="IClock"/> is the one clock that the library reads. The tests give a clock that stands at a moment that is
    /// not now, so a place that reads another clock gives another answer.
    /// </summary>
    public sealed class ClockTests
    {
        private static readonly DateTimeOffset Past = new(2020, 6, 1, 10, 20, 30, TimeSpan.Zero);

        /// <summary>A certificate that was valid in <see cref="Past"/> and is not valid today.</summary>
        private static readonly X509Certificate2 OldSigner = TestCertificates.CreateSelfSigned("CN=Heimdall old signer", Past.AddDays(-10), Past.AddDays(10));

        public static TheoryData<IPdfSigner> Signers() => [new MicrosoftPdfSigner(), new BouncyCastlePdfSigner()];

        public static TheoryData<IPdfSignatureValidator> Validators() => [new MicrosoftPdfSignatureValidator(), new BouncyCastlePdfSignatureValidator()];

        private static byte[] Sign(PdfSigningOptions options) => new MicrosoftPdfSigner().Sign(TestPdf.Create(), options);

        [Fact]
        public void TheSystemClock_Should_GiveTheTimeOfTheSystem_InUtc()
        {
            var before = DateTimeOffset.UtcNow;
            var now = new SystemClock().Now;

            Assert.InRange(now, before, DateTimeOffset.UtcNow);
            Assert.Equal(TimeSpan.Zero, now.Offset);
        }

        [Fact]
        public void TheSystemClock_Should_GiveTheTimeOfATimeProvider()
        {
            var time = new FakeTimeProvider(Past);
            var clock = new SystemClock(time);

            Assert.Equal(Past, clock.Now);

            time.Advance(TimeSpan.FromHours(3));

            Assert.Equal(Past.AddHours(3), clock.Now);
        }

        [Fact]
        public void AMissingClock_Should_BeRefused()
        {
            Assert.Throws<ArgumentNullException>(() => new SystemClock(null));
            Assert.Throws<ArgumentNullException>(() => new PdfValidationOptions { Clock = null });
            Assert.Throws<ArgumentNullException>(() => new PdfSigningOptions { Certificate = OldSigner, Clock = null });
        }

        [Fact]
        public void TheOptions_Should_HaveTheClockOfTheSystem()
        {
            Assert.IsType<SystemClock>(new PdfValidationOptions().Clock);
            Assert.IsType<SystemClock>(new PdfSigningOptions { Certificate = OldSigner }.Clock);
        }

        [Theory]
        [MemberData(nameof(Signers))]
        public void ASignature_Should_StateTheTimeOfTheClock(IPdfSigner signer)
        {
            var signed = signer.Sign(TestPdf.Create(), new PdfSigningOptions { Certificate = OldSigner, Clock = new StandingClock(Past) });

            Assert.Contains("/M (D:20200601102030", Encoding.Latin1.GetString(signed), StringComparison.Ordinal);
        }

        [Fact]
        public void AStatedSigningTime_Should_WinOverTheClock()
        {
            var clock = new StandingClock(Past);
            var signed = Sign(new PdfSigningOptions { Certificate = OldSigner, Clock = clock, SigningTime = Past.AddYears(1) });

            Assert.Contains("/M (D:20210601102030", Encoding.Latin1.GetString(signed), StringComparison.Ordinal);
            Assert.Equal(0, clock.Reads);
        }

        [Theory]
        [MemberData(nameof(Validators))]
        public void TheChainOfTheSigner_Should_BeCheckedAtTheTimeOfTheClock(IPdfSignatureValidator validator)
        {
            var signed = Sign(new PdfSigningOptions { Certificate = OldSigner });

            bool IsValid(PdfValidationOptions options) => Assert.Single(validator.Validate(signed, options)).IsValid;

            Assert.False(IsValid(new PdfValidationOptions { TrustedCertificates = [OldSigner] }));
            Assert.True(IsValid(new PdfValidationOptions { TrustedCertificates = [OldSigner], Clock = new StandingClock(Past) }));
            Assert.False(IsValid(new PdfValidationOptions { TrustedCertificates = [OldSigner], Clock = new StandingClock(Past.AddDays(11)) }));

            // a stated time wins
            Assert.False(IsValid(new PdfValidationOptions { TrustedCertificates = [OldSigner], Clock = new StandingClock(Past), VerificationTime = Past.AddDays(11) }));
        }

        [Theory]
        [MemberData(nameof(Validators))]
        public void TheChainOfATimestampAuthority_Should_BeCheckedAtTheTimeOfTheClock(IPdfSignatureValidator validator)
        {
            var authority = new FakeTimestampAuthority();
            var signed = Sign(new PdfSigningOptions
            {
                Certificate = TestCertificates.Rsa,
                TimestampClient = new MicrosoftTimestampClient(new Uri("https://tsa.example.test/tsr"), authority.CreateClient())
            });

            PdfSignatureInfo Validate(IClock clock, DateTimeOffset? statedTime = null) => Assert.Single(validator.Validate(signed, new PdfValidationOptions
            {
                TrustedCertificates = [TestCertificates.Rsa, authority.Certificate],
                Clock = clock,
                VerificationTime = statedTime
            }));

            var now = authority.Time.AddMinutes(1);
            var valid = Validate(new StandingClock(now));

            Assert.True(valid.IsValid, string.Join("; ", valid.Errors));

            // without a valid time stamp the signer is checked at the time of the clock too: one read for both chains
            var later = new StandingClock(authority.Certificate.NotAfter.ToUniversalTime().AddDays(1));

            Assert.False(Validate(later).Timestamp.IsValid);
            Assert.Equal(1, later.Reads);

            // a stated time wins, and the clock is not read
            Assert.True(Validate(later, statedTime: now).IsValid);
            Assert.Equal(1, later.Reads);
        }

        // A search of text and not a proof: a second place that reads the time of the system fails here.
        [Fact]
        public void TheLibrary_Should_ReadTheTimeInOneClass()
        {
            var clock = new Regex(@"\b(?:UtcNow|Today|Stopwatch|TickCount(?:64)?|DateTime(?:Offset)?\s*\.\s*Now|TimeProvider\s*\.\s*System)\b", RegexOptions.CultureInvariant);
            var comment = new Regex(@"//.*", RegexOptions.CultureInvariant);
            var build = new Regex(@"[\\/](?:obj|bin)[\\/]", RegexOptions.CultureInvariant);

            var files = Directory.EnumerateFiles(InteropBoundaryTests.LibraryDirectory(), "*.cs", SearchOption.AllDirectories).Where(path => !build.IsMatch(path)).ToArray();

            Assert.True(files.Length > 50, "the search did not find the sources of the library");

            // the time-stamp client has the timer of the system for its limit, and reads no time
            Assert.Equal(["AbstractTimestampClient.cs", "SystemClock.cs"],
                files.Where(path => clock.IsMatch(comment.Replace(File.ReadAllText(path), string.Empty))).Select(Path.GetFileName).Order(StringComparer.Ordinal));
        }
    }
}
