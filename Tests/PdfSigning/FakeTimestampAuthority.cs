using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Tsp;
using Org.BouncyCastle.Utilities.Collections;
using Org.BouncyCastle.X509;

namespace DevOnBike.Security.Tests.PdfSigning
{
    /// <summary>
    /// An in-process RFC 3161 time-stamping authority behind an <see cref="HttpMessageHandler"/>, so the HTTP clients
    /// can be exercised without a network. Always answers with the fixed <see cref="Time"/>.
    /// </summary>
    public sealed class FakeTimestampAuthority : HttpMessageHandler
    {
        public enum Behavior
        {
            Grant,
            Reject,
            ServerError,
            Garbage,
            WrongNonce
        }

        private readonly TimeStampResponseGenerator _generator;
        private int _serial;

        public FakeTimestampAuthority()
        {
            Certificate = TestCertificates.CreateTimestampAuthority("CN=Heimdall Test TSA");

            var bcCertificate = new X509CertificateParser().ReadCertificate(Certificate.RawData);

            using var rsa = Certificate.GetRSAPrivateKey()!;

            var key = PrivateKeyFactory.CreateKey(rsa.ExportPkcs8PrivateKey());
            var tokens = new TimeStampTokenGenerator(key, bcCertificate, TspAlgorithms.Sha256, "1.2.3.4.5.6");

            tokens.SetCertificates(CollectionUtilities.CreateStore([bcCertificate]));

            _generator = new TimeStampResponseGenerator(tokens, TspAlgorithms.Allowed);
        }

        public X509Certificate2 Certificate { get; }

        /// <summary>The time every token asserts (whole seconds, as in a token). Must lie within the authority certificate's validity.</summary>
        public DateTimeOffset Time { get; set; } = new(DateTimeOffset.UtcNow.Ticks / TimeSpan.TicksPerSecond * TimeSpan.TicksPerSecond, TimeSpan.Zero);

        public Behavior Mode { get; set; } = Behavior.Grant;

        /// <summary>Every request body received, decoded.</summary>
        public List<TimeStampRequest> Requests { get; } = [];

        public HttpClient CreateClient() => new(this, disposeHandler: false);

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Respond(request, await request.Content!.ReadAsByteArrayAsync(cancellationToken));

        protected override HttpResponseMessage Send(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Respond(request, request.Content!.ReadAsByteArrayAsync(cancellationToken).GetAwaiter().GetResult());

        private HttpResponseMessage Respond(HttpRequestMessage request, byte[] body)
        {
            Assert.Equal("application/timestamp-query", request.Content!.Headers.ContentType!.MediaType);

            var parsed = new TimeStampRequest(body);

            Requests.Add(parsed);

            if (Mode == Behavior.ServerError)
            {
                return new HttpResponseMessage(System.Net.HttpStatusCode.InternalServerError);
            }

            byte[] answer;

            switch (Mode)
            {
                case Behavior.Reject:
                    answer = [0x30, 0x05, 0x30, 0x03, 0x02, 0x01, 0x02]; // TimeStampResp { PKIStatusInfo { status rejection(2) } }

                    break;

                case Behavior.Garbage:
                    answer = [0x30, 0x03, 0x02, 0x01, 0x00];

                    break;

                case Behavior.WrongNonce:
                {
                    // a valid, granted response, but to a request with a different nonce
                    var generator = new TimeStampRequestGenerator();

                    generator.SetCertReq(true);

                    var other = generator.Generate(parsed.MessageImprintAlgOid, parsed.GetMessageImprintDigest(), parsed.Nonce.Add(BigInteger.One));

                    answer = _generator.Generate(other, new BigInteger(Interlocked.Increment(ref _serial).ToString()), Time.UtcDateTime).GetEncoded();

                    break;
                }

                default:
                    answer = _generator.Generate(parsed, new BigInteger(Interlocked.Increment(ref _serial).ToString()), Time.UtcDateTime).GetEncoded();

                    break;
            }

            return new HttpResponseMessage(System.Net.HttpStatusCode.OK)
            {
                Content = new ByteArrayContent(answer) { Headers = { ContentType = new("application/timestamp-reply") } }
            };
        }
    }
}
