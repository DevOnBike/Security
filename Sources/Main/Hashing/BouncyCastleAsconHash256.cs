using DevOnBike.Heimdall.Hashing.Abstractions;
using Org.BouncyCastle.Crypto.Digests;

namespace DevOnBike.Heimdall.Hashing
{
    /// <summary>
    /// Ascon-Hash256 (NIST SP 800-232), the NIST lightweight-cryptography hash,
    /// using Bouncy Castle. 256-bit digest. Intended for constrained environments;
    /// for general server-side use prefer SHA-256 / SHA3-256.
    /// </summary>
    public sealed class BouncyCastleAsconHash256 : IHasher
    {
        public string Id => "Ascon-Hash256";

        /// <inheritdoc />
        public int HashSizeInBytes => 32;

        public static readonly BouncyCastleAsconHash256 Instance = new();

        /// <inheritdoc />
        public byte[] Hash(ReadOnlySpan<byte> source)
        {
            var digest = new AsconHash256();
            var hash = new byte[digest.GetDigestSize()];

            digest.BlockUpdate(source);
            digest.DoFinal(hash, 0);

            return hash;
        }

        /// <inheritdoc />
        public async ValueTask<byte[]> HashAsync(Stream source, CancellationToken cancellation)
        {
            var digest = new AsconHash256();
            var hash = new byte[digest.GetDigestSize()];
            var buffer = new byte[4096];
            int bytesRead;

            while ((bytesRead = await source.ReadAsync(buffer, cancellation).ConfigureAwait(false)) > 0)
            {
                digest.BlockUpdate(buffer, 0, bytesRead);
            }

            digest.DoFinal(hash, 0);

            return hash;
        }
    }
}
