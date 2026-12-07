using DevOnBike.Heimdall.Cryptography.Abstractions;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;

namespace DevOnBike.Heimdall.Cryptography
{
    /// <summary>
    /// An implementation of <see cref="IKeyDerivationFunction"/> using HKDF
    /// (RFC 5869, HMAC-based extract-and-expand) from Bouncy Castle —
    /// byte-compatible with <c>MicrosoftHkdfKeyDerivationFunction</c>.
    /// Mapping of the generic parameters: <c>label</c> is used as the HKDF salt,
    /// <c>context</c> as the HKDF info. Both are public values.
    /// </summary>
    public sealed class BouncyCastleHkdfKeyDerivationFunction : IKeyDerivationFunction
    {
        private readonly Func<IDigest> _digestFactory;

        public BouncyCastleHkdfKeyDerivationFunction(Func<IDigest> digestFactory)
        {
            _digestFactory = digestFactory;
        }

        public BouncyCastleHkdfKeyDerivationFunction() : this(() => new Sha256Digest())
        {
        }

        /// <inheritdoc />
        public byte[] DeriveKey(
            ReadOnlySpan<byte> ikm,
            int outputLength,
            ReadOnlySpan<byte> label,
            ReadOnlySpan<byte> context)
        {
            if (outputLength <= 0)
            {
                throw new ArgumentOutOfRangeException(nameof(outputLength), "Output length must be positive.");
            }

            var generator = new HkdfBytesGenerator(_digestFactory());

            generator.Init(new HkdfParameters(ikm.ToArray(), label.ToArray(), context.ToArray()));

            var output = new byte[outputLength];

            generator.GenerateBytes(output, 0, outputLength);

            return output;
        }
    }
}
