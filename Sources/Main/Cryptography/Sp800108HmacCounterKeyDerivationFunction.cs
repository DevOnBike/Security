using System.Security.Cryptography;
using DevOnBike.Heimdall.Cryptography.Abstractions;

namespace DevOnBike.Heimdall.Cryptography
{
    /// <summary>
    /// An implementation of IKeyDerivationFunction using the NIST SP 800-108
    /// HMAC-based KDF in Counter Mode, available in .NET.
    /// </summary>
    public sealed class Sp800108HmacCounterKeyDerivationFunction : IKeyDerivationFunction
    {
        private readonly HashAlgorithmName _hashAlgorithm;

        public Sp800108HmacCounterKeyDerivationFunction(HashAlgorithmName hashAlgorithm)
        {
            _hashAlgorithm = hashAlgorithm;
        }

        public Sp800108HmacCounterKeyDerivationFunction() : this(HashAlgorithmName.SHA256)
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

            using var kdf = new SP800108HmacCounterKdf(ikm, _hashAlgorithm);

#pragma warning disable HMD006 // this overload returns the array of the platform, as in 11.2.0; the overload with a destination is the one for a key
            return kdf.DeriveKey(label, context, outputLength);
#pragma warning restore HMD006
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

            using var kdf = new SP800108HmacCounterKdf(ikm, _hashAlgorithm);

            kdf.DeriveKey(label, context, destination);
        }
    }
}
