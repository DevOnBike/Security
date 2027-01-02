using Xunit.Sdk;

namespace DevOnBike.Security.Tests
{
    /// <summary>
    /// <see cref="TestThreads"/> itself: a helper that loses the failure of a thread makes every test that uses it
    /// a test that cannot fail.
    /// </summary>
    public sealed class TestThreadsTests
    {
        [Fact]
        public void Run_Should_FailTheTest_WhenOneThreadFails()
        {
            // Act
            var failure = Assert.ThrowsAny<XunitException>(() => TestThreads.Run(4, thread =>
            {
                if (thread == 2)
                {
                    throw new InvalidDataException("the third thread failed");
                }
            }));

            // Assert
            Assert.Contains("the third thread failed", failure.Message, StringComparison.Ordinal);
        }

        [Fact]
        public void Run_Should_StartAllThreadsAtOneMoment_AndReturnWhenAllEnded()
        {
            // Arrange
            var inside = 0;
            var most = 0;
            var ended = 0;
            var ranBeside = false;

            using var all = new CountdownEvent(4);

            // Act: each thread waits for the three others, so the run ends only if all four run at one time
            TestThreads.Run(
                4,
                _ =>
                {
                    var now = Interlocked.Increment(ref inside);

                    InterlockedMax(ref most, now);
                    all.Signal();

                    Assert.True(all.Wait(TimeSpan.FromSeconds(60)), "the other threads did not start");

                    Interlocked.Increment(ref ended);
                },
                () => ranBeside = true);

            // Assert
            Assert.Equal(4, most);
            Assert.Equal(4, ended);
            Assert.True(ranBeside);
        }

        [Fact]
        public void Fill_Should_GiveTheSameBytesForASeed_AndOtherBytesForAnotherSeed()
        {
            Assert.Equal(TestThreads.Pattern(64, 7), TestThreads.Pattern(64, 7));
            Assert.NotEqual(TestThreads.Pattern(64, 7), TestThreads.Pattern(64, 8));
            Assert.NotEqual(TestThreads.Pattern(64, 0), new byte[64]);
        }

        private static void InterlockedMax(ref int target, int value)
        {
            int seen;

            do
            {
                seen = Volatile.Read(ref target);
            }
            while (seen < value && Interlocked.CompareExchange(ref target, value, seen) != seen);
        }
    }
}
