using DevOnBike.Heimdall;
using DevOnBike.Heimdall.Primitives;
using Microsoft.AspNetCore.DataProtection;

namespace DevOnBike.Security.Tests
{
    /// <summary>
    /// Tests for the secure in-memory storage primitives shipped with the package.
    /// </summary>
    public sealed class SafeMemoryTests
    {
        [Fact]
        public void SafeByteArray_Dispose_Should_ZeroTheBuffer()
        {
            var buffer = new byte[] { 1, 2, 3, 4, 5 };

            using (new SafeByteArray(buffer))
            {
            }

            Assert.All(buffer, b => Assert.Equal(0, b));
        }

        [Fact]
        public void SafeByteArray_Create_Should_ReturnZeroedBufferOfRequestedLength()
        {
            using var safe = SafeByteArray.Create(32);

            Assert.Equal(32, safe.Length);
            Assert.All(((byte[])safe), b => Assert.Equal(0, b));
        }

        [Fact]
        public void SafeByteArray_Create_Should_RejectNegativeLength()
        {
            Assert.Throws<ArgumentOutOfRangeException>(() => SafeByteArray.Create(-1));
        }

        [Fact]
        public void SafeByteArray_Default_Should_NotThrow()
        {
            var safe = default(SafeByteArray);

            Assert.Equal(0, safe.Length);

            safe.Dispose(); // must not throw on a default instance
        }

        [Fact]
        public void SafeByteSpan_Dispose_Should_ZeroTheBuffer()
        {
            Span<byte> buffer = stackalloc byte[8];
            buffer.Fill(0xAB);

            new SafeByteSpan(buffer).Dispose();

            for (var i = 0; i < buffer.Length; i++)
            {
                Assert.Equal(0, buffer[i]);
            }
        }

        [Fact]
        public void IsNullOrEmpty_Should_BeTrue_ForNullSecret()
        {
            ISecret secret = null;

            Assert.True(secret.IsNullOrEmpty());
        }

        [Fact]
        public void IsNullOrEmpty_Should_BeFalse_ForNonEmptySecret()
        {
            using var secret = new Secret(new byte[] { 1, 2, 3 });

            Assert.False(secret.IsNullOrEmpty());
        }
    }
}
