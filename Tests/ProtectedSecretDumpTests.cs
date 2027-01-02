using DevOnBike.Heimdall;
using DevOnBike.Heimdall.Primitives;

namespace DevOnBike.Security.Tests
{
    /// <summary>
    /// A full dump of the test process, written while a secret is at rest. In the collection that runs alone: the
    /// dump stops or slows the other threads of the process for its time.
    /// </summary>
    [Collection(TimingSensitiveCollection.Name)]
    public sealed class ProtectedSecretDumpTests
    {
        [RequiresSystemFact(SystemFeature.FullDump)]
        public void AFullDump_Should_NotHoldASecretAtRest()
        {
            // Arrange: each pattern is computed in its final place, so the process holds it once
            var control = GC.AllocateArray<byte>(48, pinned: true);

            Fill(control, 1);

            using var atRest = ProtectedSecret.Create(48, 2UL, static (bytes, seed) => Fill(bytes, seed));

            var path = ProcessDump.NewFile();

            try
            {
                // Act
                ProcessDump.WriteFull(path);

                var found = ProcessDump.Contains(path, Pattern(1), Pattern(2), Pattern(3));

                // Assert: the search finds memory of the process, and finds nothing that was never there
                Assert.True(found[0], "the dump does not hold the control in a pinned array: the search proves nothing");
                Assert.False(found[2], "the dump holds a pattern that the process never had: the search proves nothing");
                Assert.False(found[1], "the dump holds a secret that was at rest");
            }
            finally
            {
                File.Delete(path);
            }

            Assert.True(atRest.Expose(Pattern(2), static (bytes, expected) => bytes.SequenceEqual(expected)));
            GC.KeepAlive(control);
        }

        private static byte[] Pattern(ulong seed)
        {
            var pattern = new byte[48];

            Fill(pattern, seed);

            return pattern;
        }

        private static void Fill(Span<byte> bytes, ulong seed)
        {
            var x = (seed * 0x9E3779B97F4A7C15UL) + 1;

            for (var i = 0; i < bytes.Length; i++)
            {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                bytes[i] = (byte)(x >> 24);
            }
        }
    }
}
