using System.Security.Cryptography;
using DevOnBike.Heimdall.Cryptography.Abstractions;

namespace DevOnBike.Heimdall.Cryptography
{
    /// <summary>
    /// An implementation of <see cref="IKeyDerivationFunction"/> using HKDF
    /// (RFC 5869, HMAC-based extract-and-expand), an approved two-step KDF per
    /// NIST SP 800-56C Rev. 2.
    /// Mapping of the generic parameters: <c>label</c> is used as the HKDF salt,
    /// <c>context</c> as the HKDF info. Both are public values.
    /// </summary>
    public sealed class MicrosoftHkdfKeyDerivationFunction : IKeyDerivationFunction
    {
        private readonly HashAlgorithmName _hashAlgorithm;

        public MicrosoftHkdfKeyDerivationFunction(HashAlgorithmName hashAlgorithm)
        {
            _hashAlgorithm = hashAlgorithm;
        }

        public MicrosoftHkdfKeyDerivationFunction() : this(HashAlgorithmName.SHA256)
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

            var output = new byte[outputLength];

            HKDF.DeriveKey(_hashAlgorithm, ikm, output, salt: label, info: context);

            return output;
        }

        /// <inheritdoc />
        public void DeriveKey(
            ReadOnlySpan<byte> ikm,
            Span<byte> destination,
            ReadOnlySpan<byte> label,
            ReadOnlySpan<byte> context)
        {
            if (destination.IsEmpty)
            {
                throw new ArgumentException("The destination must not be empty.", nameof(destination));
            }

            HKDF.DeriveKey(_hashAlgorithm, ikm, destination, salt: label, info: context);
        }
    }
}
