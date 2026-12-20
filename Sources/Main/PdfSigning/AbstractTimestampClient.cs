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
    /// Responses larger than <see cref="MaxResponseLength"/> are refused.
    /// </para>
    /// </summary>
    public abstract class AbstractTimestampClient : ITimestampClient
    {
        /// <summary>Largest accepted authority response; a token with a certificate chain is a few kilobytes.</summary>
        public const int MaxResponseLength = 1024 * 1024;

        private static readonly Lazy<HttpClient> SharedClient = new(() => new HttpClient { Timeout = TimeSpan.FromSeconds(30) });

        private readonly HttpClient _httpClient;

        /// <param name="authority">URL of the time-stamping authority (http or https).</param>
        /// <param name="httpClient">Client to use; a shared client with a 30 second timeout when null.</param>
        protected AbstractTimestampClient(Uri authority, HttpClient httpClient = null)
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
        public string PolicyOid { get; init; }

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
            using var request = CreateMessage(EncodeRequest(messageImprint, hashAlgorithm, nonce));
            using var response = _httpClient.Send(request, HttpCompletionOption.ResponseHeadersRead);

            response.EnsureSuccessStatusCode();

            using var stream = response.Content.ReadAsStream();

            return DecodeResponse(ReadLimited(stream), messageImprint, hashAlgorithm, nonce);
        }

        /// <inheritdoc />
        public async Task<byte[]> GetTimestampTokenAsync(byte[] messageImprint, HashAlgorithmName hashAlgorithm, CancellationToken cancellationToken = default)
        {
            var nonce = Prepare(messageImprint, hashAlgorithm);
            using var request = CreateMessage(EncodeRequest(messageImprint, hashAlgorithm, nonce));
            using var response = await _httpClient.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken).ConfigureAwait(false);

            response.EnsureSuccessStatusCode();

            await using var stream = await response.Content.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false);

            using var buffer = new MemoryStream();

            await CopyLimitedAsync(stream, buffer, cancellationToken).ConfigureAwait(false);

            return DecodeResponse(buffer.ToArray(), messageImprint, hashAlgorithm, nonce);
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
