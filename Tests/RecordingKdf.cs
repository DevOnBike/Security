using DevOnBike.Heimdall.Cryptography;
using DevOnBike.Heimdall.Cryptography.Abstractions;

namespace DevOnBike.Security.Tests
{
    /// <summary>Counts which overload of the key derivation the caller used.</summary>
    internal sealed class RecordingKdf : IKeyDerivationFunction
    {
        private readonly MicrosoftHkdfKeyDerivationFunction _inner = new();

        public int AsANewArray { get; private set; }

        public int IntoADestination { get; private set; }

        public byte[] DeriveKey(ReadOnlySpan<byte> ikm, int outputLength, ReadOnlySpan<byte> label, ReadOnlySpan<byte> context)
        {
            AsANewArray++;

            return _inner.DeriveKey(ikm, outputLength, label, context);
        }

        public void DeriveKey(ReadOnlySpan<byte> ikm, Span<byte> destination, ReadOnlySpan<byte> label, ReadOnlySpan<byte> context)
        {
            IntoADestination++;

            _inner.DeriveKey(ikm, destination, label, context);
        }
    }
}
