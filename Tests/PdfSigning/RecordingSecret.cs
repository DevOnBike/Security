using Microsoft.AspNetCore.DataProtection;

namespace DevOnBike.Security.Tests.PdfSigning
{
    /// <summary>A secret that counts its reads and keeps the array of the last one.</summary>
    internal sealed class RecordingSecret(byte[] value) : ISecret
    {
        public int Reads { get; private set; }

        public byte[] LastBuffer { get; private set; }

        public int Length => value.Length;

        public void WriteSecretIntoBuffer(ArraySegment<byte> buffer)
        {
            Reads++;
            LastBuffer = buffer.Array;
            value.CopyTo(buffer.AsSpan());
        }

        public void Dispose()
        {
        }
    }
}
