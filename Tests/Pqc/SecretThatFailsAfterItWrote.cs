using Microsoft.AspNetCore.DataProtection;

namespace DevOnBike.Security.Tests.Pqc
{
    /// <summary>A secret that fails with the key in the buffer of the caller already.</summary>
    internal sealed class SecretThatFailsAfterItWrote(int length) : ISecret
    {
        public int Length => length;

        public void WriteSecretIntoBuffer(ArraySegment<byte> buffer)
        {
            buffer.AsSpan().Fill(0xA5);

            throw new TimeoutException("the secret failed");
        }

        public void Dispose()
        {
        }
    }
}
