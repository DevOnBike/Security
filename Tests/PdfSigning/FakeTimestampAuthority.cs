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
            WrongNonce,

            /// <summary>A granted answer for this request in which one byte of the token's signature value is changed.</summary>
            BadTokenSignature,

            /// <summary>Answers with headers, then a body that never ends (see <see cref="StallingStream"/>).</summary>
            StallingBody,

            /// <summary>Does not answer at all until the request is cancelled.</summary>
            NoAnswer
        }

        private readonly TimeStampResponseGenerator _generator;
        private int _serial;

        public FakeTimestampAuthority() : this(TestCertificates.CreateTimestampAuthority("CN=Heimdall Test TSA"))
        {
        }

        /// <summary>
        /// An authority that signs with <paramref name="certificate"/>. With <paramref name="time"/> every token states that
        /// time, in its content and in the signing-time attribute of its signature, as a forger who back-dates a token
        /// writes it; the time must lie inside the validity of the certificate.
        /// </summary>
        /// <param name="certificate">The certificate whose key signs the tokens.</param>
        /// <param name="time">The time that every token states; null for the default.</param>
        /// <param name="presentedCertificate">
        /// The certificate that the tokens carry and name, when it is not <paramref name="certificate"/>: the authority
        /// then chooses the key that the client must check.
        /// </param>
        public FakeTimestampAuthority(X509Certificate2 certificate, DateTimeOffset? time = null, byte[] presentedCertificate = null)
        {
            Certificate = certificate;

            if (time is { } stated)
            {
                Time = stated;
            }

            var bcCertificate = new X509CertificateParser().ReadCertificate(presentedCertificate ?? Certificate.RawData);

            using var rsa = Certificate.GetRSAPrivateKey()!;

            var key = PrivateKeyFactory.CreateKey(rsa.ExportPkcs8PrivateKey());
            // without this attribute the generator writes the real time of signing, which gives a back-dated token away
            var attributes = time is null
                ? null
                : new Org.BouncyCastle.Asn1.Cms.AttributeTable(new Org.BouncyCastle.Asn1.Asn1EncodableVector
                {
                    new Org.BouncyCastle.Asn1.Cms.Attribute(Org.BouncyCastle.Asn1.Cms.CmsAttributes.SigningTime,
                        new Org.BouncyCastle.Asn1.DerSet(new Org.BouncyCastle.Asn1.Cms.Time(Time.UtcDateTime)))
                });

            var tokens = new TimeStampTokenGenerator(key, bcCertificate, TspAlgorithms.Sha256, "1.2.3.4.5.6", attributes, null);

            tokens.SetCertificates(CollectionUtilities.CreateStore([bcCertificate]));

            _generator = new TimeStampResponseGenerator(tokens, TspAlgorithms.Allowed);
        }

        public X509Certificate2 Certificate { get; }

        /// <summary>The time every token asserts (whole seconds, as in a token). Must lie within the authority certificate's validity.</summary>
        public DateTimeOffset Time { get; set; } = new(DateTimeOffset.UtcNow.Ticks / TimeSpan.TicksPerSecond * TimeSpan.TicksPerSecond, TimeSpan.Zero);

        public Behavior Mode { get; set; } = Behavior.Grant;

        /// <summary>Applied to every granted answer before it is sent; the identity by default.</summary>
        public Func<byte[], byte[]> Mutate { get; set; } = answer => answer;

        /// <summary>The body of the last <see cref="Behavior.StallingBody"/> answer.</summary>
        public StallingStream LastStallingBody { get; private set; }

        /// <summary>Every request body received, decoded.</summary>
        public List<TimeStampRequest> Requests { get; } = [];

        public HttpClient CreateClient() => new(this, disposeHandler: false);

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            if (Mode == Behavior.NoAnswer)
            {
                await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken);
            }

            return Respond(request, await request.Content!.ReadAsByteArrayAsync(cancellationToken));
        }

        protected override HttpResponseMessage Send(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            if (Mode == Behavior.NoAnswer)
            {
                cancellationToken.WaitHandle.WaitOne();
                cancellationToken.ThrowIfCancellationRequested();
            }

            return Respond(request, request.Content!.ReadAsByteArrayAsync(cancellationToken).GetAwaiter().GetResult());
        }

        private HttpResponseMessage Respond(HttpRequestMessage request, byte[] body)
        {
            Assert.Equal("application/timestamp-query", request.Content!.Headers.ContentType!.MediaType);

            var parsed = new TimeStampRequest(body);

            Requests.Add(parsed);

            if (Mode == Behavior.ServerError)
            {
                return new HttpResponseMessage(System.Net.HttpStatusCode.InternalServerError);
            }

            if (Mode == Behavior.StallingBody)
            {
                LastStallingBody = new StallingStream();

                return new HttpResponseMessage(System.Net.HttpStatusCode.OK)
                {
                    Content = new StreamContent(LastStallingBody) { Headers = { ContentType = new("application/timestamp-reply") } }
                };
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

                case Behavior.BadTokenSignature:
                {
                    var granted = _generator.Generate(parsed, new BigInteger(Interlocked.Increment(ref _serial).ToString()), Time.UtcDateTime);
                    var signature = granted.TimeStampToken.ToCmsSignedData().GetSignerInfos().GetSigners().First().GetSignature();

                    answer = granted.GetEncoded();

                    // the signature value is 256 random-looking bytes: it occurs once in the answer
                    var at = answer.AsSpan().IndexOf(signature);

                    Assert.True(at > 0);
                    answer[at + signature.Length / 2] ^= 0x01;

                    break;
                }

                default:
                    answer = Mutate(_generator.Generate(parsed, new BigInteger(Interlocked.Increment(ref _serial).ToString()), Time.UtcDateTime).GetEncoded());

                    break;
            }

            return new HttpResponseMessage(System.Net.HttpStatusCode.OK)
            {
                Content = new ByteArrayContent(answer) { Headers = { ContentType = new("application/timestamp-reply") } }
            };
        }

        /// <summary>
        /// A response body that never sends a byte: a read blocks until the stream is disposed or the read is cancelled.
        /// So that a client without a deadline makes a test fail and not hang, a read gives up after
        /// <see cref="SafetyNet"/> and reports the end of the stream.
        /// </summary>
        public sealed class StallingStream : Stream
        {
            public static readonly TimeSpan SafetyNet = TimeSpan.FromSeconds(20);

            private readonly ManualResetEventSlim _disposed = new(false);

            /// <summary>True when a read ran into <see cref="SafetyNet"/>: nobody stopped it.</summary>
            public bool GaveUp { get; private set; }

            public override bool CanRead => true;

            public override bool CanSeek => false;

            public override bool CanWrite => false;

            public override long Length => throw new NotSupportedException();

            public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

            public override int Read(byte[] buffer, int offset, int count)
            {
                if (_disposed.Wait(SafetyNet))
                {
                    throw new ObjectDisposedException(nameof(StallingStream));
                }

                GaveUp = true;

                return 0;
            }

            public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
            {
                try
                {
                    await Task.Delay(SafetyNet, cancellationToken);
                }
                catch (OperationCanceledException) when (_disposed.IsSet)
                {
                    throw new ObjectDisposedException(nameof(StallingStream));
                }

                GaveUp = true;

                return 0;
            }

            public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
                ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

            protected override void Dispose(bool disposing)
            {
                _disposed.Set();
                base.Dispose(disposing);
            }

            public override void Flush()
            {
            }

            public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

            public override void SetLength(long value) => throw new NotSupportedException();

            public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        }
    }
}
