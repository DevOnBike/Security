using DevOnBike.Heimdall.Cryptography.Abstractions;

namespace DevOnBike.Security.Tests
{
    /// <summary>
    /// A key derivation function that fails with a part of the key in the destination already. A buffer that a
    /// failed step never wrote holds zeros with and without a wipe, so only this shape shows the wipe.
    /// </summary>
    internal sealed class KdfThatFailsAfterItWrote : IKeyDerivationFunction
    {
        public byte[] DeriveKey(ReadOnlySpan<byte> ikm, int outputLength, ReadOnlySpan<byte> label, ReadOnlySpan<byte> context)
        {
            throw new InvalidOperationException("the key derivation failed");
        }

        public void DeriveKey(ReadOnlySpan<byte> ikm, Span<byte> destination, ReadOnlySpan<byte> label, ReadOnlySpan<byte> context)
        {
            destination[..(destination.Length / 2)].Fill(0xA5);

            throw new InvalidOperationException("the key derivation failed");
        }
    }
}
