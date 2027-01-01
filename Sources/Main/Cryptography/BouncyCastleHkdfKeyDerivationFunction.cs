using System.Security.Cryptography;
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

            var output = new byte[outputLength];

            try
            {
                DeriveKey(ikm, output.AsSpan(), label, context);
            }
            catch
            {
                CryptographicOperations.ZeroMemory(output);

                throw;
            }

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

            var generator = new HkdfBytesGenerator(_digestFactory());

            // Bouncy Castle takes arrays, so the key material is copied once here, into an array that the garbage
            // collector never moves. This copy is wiped; the copies that Bouncy Castle makes of it inside its own
            // objects are not reachable and stay until they are collected.
            var keyMaterial = GC.AllocateUninitializedArray<byte>(ikm.Length, pinned: true);

            ikm.CopyTo(keyMaterial);

            try
            {
                generator.Init(new HkdfParameters(keyMaterial, label.ToArray(), context.ToArray()));
                generator.GenerateBytes(destination);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(keyMaterial);
            }
        }
    }
}
