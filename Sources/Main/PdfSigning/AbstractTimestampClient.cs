using System.Net.Http.Headers;
using System.Security.Cryptography;
using DevOnBike.Heimdall.PdfSigning.Abstractions;

namespace DevOnBike.Heimdall.PdfSigning
{
    /// <summary>
    /// HTTP transport of an RFC 3161 client (<c>application/timestamp-query</c> POST), shared by every implementation.
    /// Subclasses only encode the <c>TimeStampReq</c> and decode and validate the <c>TimeStampResp</c>.
    /// <para>
    /// Credentials (HTTP basic auth, client certificates, proxies) are configured on the <see cref="HttpClient"/> you pass in.
    /// Responses larger than <see cref="MaxResponseLength"/> are refused, and one exchange may take at most
    /// <see cref="RequestTimeout"/>.
    /// </para>
    /// </summary>
    public abstract class AbstractTimestampClient : ITimestampClient
    {
        /// <summary>Largest accepted authority response; a token with a certificate chain is a few kilobytes.</summary>
        public const int MaxResponseLength = 1024 * 1024;

        private static readonly Lazy<HttpClient> SharedClient = new(() => new HttpClient { Timeout = TimeSpan.FromSeconds(30) });

        private readonly HttpClient _httpClient;
        private readonly TimeSpan _requestTimeout = TimeSpan.FromSeconds(30);

        /// <param name="authority">URL of the time-stamping authority (http or https).</param>
        /// <param name="httpClient">Client to use; a shared client with a 30 second timeout when null.</param>
        protected AbstractTimestampClient(Uri authority, HttpClient? httpClient = null)
        {
            ArgumentNullException.ThrowIfNull(authority);

            if (!authority.IsAbsoluteUri || authority.Scheme is not ("http" or "https"))
            {
                throw new ArgumentException("The time-stamping authority must be an absolute http or https URL.", nameof(authority));
            }

            Authority = authority;
            _httpClient = httpClient ?? SharedClient.Value;
        }

        /// <summary>URL of the time-stamping authority.</summary>
        public Uri Authority { get; }

        /// <summary>Optional TSA policy OID to request (<c>reqPolicy</c>); the authority's default when null.</summary>
        public string? PolicyOid { get; init; }

        /// <summary>
        /// Time limit for one exchange with the authority: the request, the headers of the answer and its body together.
        /// 30 seconds by default; <see cref="System.Threading.Timeout.InfiniteTimeSpan"/> switches the limit off.
        /// When it passes, both methods raise <see cref="TaskCanceledException"/> with a <see cref="TimeoutException"/>
        /// inside, as <see cref="HttpClient"/> does for its own <see cref="HttpClient.Timeout"/>.
        /// <para>
        /// The timeout of the <see cref="HttpClient"/> still applies, but it ends when the headers have arrived, so alone it
        /// does not bound an answer whose body never ends: before 11.3.0 such an authority blocked the signing call for good.
        /// </para>
        /// <para>
        /// The synchronous method cannot cancel a read of the body; it closes the answer under the read. A handler can
        /// then go on reading for a short time (<c>SocketsHttpHandler.ResponseDrainTimeout</c>, 2 seconds by default), so
        /// the synchronous call can end that much after the limit. An answer that was complete only after the limit is
        /// refused all the same. The asynchronous method ends at the limit. The limit does not cover what a handler does
        /// without regard to the cancellation token, such as a synchronous name lookup.
        /// </para>
        /// </summary>
        public TimeSpan RequestTimeout
        {
            get => _requestTimeout;
            init
            {
                if ((value <= TimeSpan.Zero && value != System.Threading.Timeout.InfiniteTimeSpan) || value.TotalMilliseconds > int.MaxValue)
                {
                    throw new ArgumentOutOfRangeException(nameof(value), "The time limit must be positive (or Timeout.InfiniteTimeSpan) and at most about 24 days.");
                }

                _requestTimeout = value;
            }
        }

        /// <summary>Encodes a <c>TimeStampReq</c> that asks for the authority's certificate to be included.</summary>
        private protected abstract byte[] EncodeRequest(byte[] imprint, HashAlgorithmName hashAlgorithm, byte[] nonce);

        /// <summary>
        /// Checks a <c>TimeStampResp</c> (granted status, nonce, imprint) against the request and returns the DER
        /// <c>TimeStampToken</c>. Must throw <see cref="CryptographicException"/> for anything that is not a valid answer.
        /// </summary>
        private protected abstract byte[] DecodeResponse(byte[] response, byte[] imprint, HashAlgorithmName hashAlgorithm, byte[] nonce);

        /// <inheritdoc />
        public byte[] GetTimestampToken(byte[] messageImprint, HashAlgorithmName hashAlgorithm)
        {
            var nonce = Prepare(messageImprint, hashAlgorithm);
            var encoded = EncodeRequest(messageImprint, hashAlgorithm, nonce);
            byte[] answer;

            using var deadline = new CancellationTokenSource(RequestTimeout);

            try
            {
                using var request = CreateMessage(encoded);
                using var response = _httpClient.Send(request, HttpCompletionOption.ResponseHeadersRead, deadline.Token);

                response.EnsureSuccessStatusCode();

                // A synchronous read takes no cancellation token and the timeout of the HttpClient ended with the headers:
                // when the deadline passes, close the response under the read, which then fails.
                using var abort = deadline.Token.Register(static state => ((HttpResponseMessage)state!).Dispose(), response);
                using var stream = response.Content.ReadAsStream(deadline.Token);

                answer = ReadLimited(stream);
            }
            catch (Exception exception) when (IsDeadline(exception, deadline, CancellationToken.None))
            {
                throw TimedOut(exception);
            }

            // The read can also end without an error after the response was closed under it: the handler read the rest
            // of the body on the same connection, and the two readers can have shared the bytes. That is not an answer.
            if (deadline.IsCancellationRequested)
            {
                throw TimedOut(null);
            }

            return DecodeResponse(answer, messageImprint, hashAlgorithm, nonce);
        }

        /// <inheritdoc />
        public async Task<byte[]> GetTimestampTokenAsync(byte[] messageImprint, HashAlgorithmName hashAlgorithm, CancellationToken cancellationToken = default)
        {
            var nonce = Prepare(messageImprint, hashAlgorithm);
            var encoded = EncodeRequest(messageImprint, hashAlgorithm, nonce);
            byte[] answer;

            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);

            deadline.CancelAfter(RequestTimeout);

            try
            {
                using var request = CreateMessage(encoded);
                using var response = await _httpClient.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, deadline.Token).ConfigureAwait(false);

                response.EnsureSuccessStatusCode();

                await using var stream = await response.Content.ReadAsStreamAsync(deadline.Token).ConfigureAwait(false);

                using var buffer = new MemoryStream();

                await CopyLimitedAsync(stream, buffer, deadline.Token).ConfigureAwait(false);

                answer = buffer.ToArray();
            }
            catch (Exception exception) when (IsDeadline(exception, deadline, cancellationToken))
            {
                throw TimedOut(exception);
            }

            return DecodeResponse(answer, messageImprint, hashAlgorithm, nonce);
        }

        /// <summary>
        /// True when <paramref name="exception"/> is how the exchange ended because <paramref name="deadline"/> passed, and
        /// not because the caller cancelled: a cancellation, or the failed read of a response that was closed under it.
        /// A read that is closed from another thread can fail in more ways than a list can name (also with the message of
        /// a body that is too long or cut short), so after the deadline every failure of the exchange is the deadline.
        /// </summary>
        private static bool IsDeadline(Exception exception, CancellationTokenSource deadline, CancellationToken caller) =>
            deadline.IsCancellationRequested
            && !caller.IsCancellationRequested
            && exception is not OutOfMemoryException;

        /// <summary>The exception of a passed deadline: what <see cref="HttpClient"/> raises for its own timeout.</summary>
        private TaskCanceledException TimedOut(Exception? cause)
        {
            var message = FormattableString.Invariant(
                $"The time-stamping authority did not answer completely within {RequestTimeout.TotalSeconds} seconds.");

            return new TaskCanceledException(message, new TimeoutException(message, cause));
        }

        private static byte[] Prepare(byte[] imprint, HashAlgorithmName hashAlgorithm)
        {
            ArgumentNullException.ThrowIfNull(imprint);

            var expected = PdfSigningAttributes.Hash(hashAlgorithm, []).Length; // also validates the algorithm

            if (imprint.Length != expected)
            {
                throw new ArgumentException($"A {hashAlgorithm.Name} message imprint must be {expected} bytes, not {imprint.Length}.", nameof(imprint));
            }

            // random positive nonce whose encoding has no leading zero byte, so every implementation writes the same INTEGER
            var nonce = RandomNumberGenerator.GetBytes(8);

            nonce[0] = (byte)((nonce[0] & 0x3F) | 0x40);

            return nonce;
        }

        private HttpRequestMessage CreateMessage(byte[] body)
        {
            var message = new HttpRequestMessage(HttpMethod.Post, Authority) { Content = new ByteArrayContent(body) };

            message.Content.Headers.ContentType = new MediaTypeHeaderValue("application/timestamp-query");
            message.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/timestamp-reply"));

            return message;
        }

        private static byte[] ReadLimited(Stream stream)
        {
            using var buffer = new MemoryStream();
            var chunk = new byte[8192];
            int read;

            while ((read = stream.Read(chunk, 0, chunk.Length)) > 0)
            {
                if (buffer.Length + read > MaxResponseLength)
                {
                    throw new CryptographicException("The time-stamping authority sent an implausibly large response.");
                }

                buffer.Write(chunk, 0, read);
            }

            return buffer.ToArray();
        }

        private static async Task CopyLimitedAsync(Stream source, Stream target, CancellationToken cancellationToken)
        {
            var chunk = new byte[8192];
            int read;

            while ((read = await source.ReadAsync(chunk, cancellationToken).ConfigureAwait(false)) > 0)
            {
                if (target.Length + read > MaxResponseLength)
                {
                    throw new CryptographicException("The time-stamping authority sent an implausibly large response.");
                }

                target.Write(chunk, 0, read);
            }
        }
    }
}
