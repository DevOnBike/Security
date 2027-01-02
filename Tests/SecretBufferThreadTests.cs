using DevOnBike.Heimdall.Primitives;

namespace DevOnBike.Security.Tests
{
    /// <summary>
    /// <see cref="SafeByteArray"/> and <see cref="SecretBytes"/> under several threads. Neither type shares state
    /// between two buffers, and these tests pin that: a thread gets an array of its own, the array never moves, and
    /// the wipe of one buffer does not touch another.
    ///
    /// <para><see cref="SafeByteSpan"/> has no test here: its memory is the stack of one thread, which no other
    /// thread has.</para>
    /// </summary>
    public sealed class SecretBufferThreadTests
    {
        private const int Threads = 8;
        private const int Length = 64;

        private static bool NeverMoves(byte[] array) => GC.GetGeneration(array) == GC.MaxGeneration;

        [Fact]
        public void ManyThreads_Should_GetBuffersOfTheirOwn_AndWipeOnlyThose()
        {
            // Arrange
            var shared = 0;
            var moved = 0;
            var notWiped = 0;

            // Act
            TestThreads.Run(Threads, thread =>
            {
                var alive = new Queue<(SafeByteArray Buffer, int Seed)>();

                void Retire((SafeByteArray Buffer, int Seed) entry)
                {
                    byte[] array = entry.Buffer;

                    // the buffer kept its bytes while this thread and seven others wrote and wiped theirs
                    if (!array.AsSpan().SequenceEqual(TestThreads.Pattern(Length, entry.Seed)))
                    {
                        Interlocked.Increment(ref shared);
                    }

                    if (!NeverMoves(array))
                    {
                        Interlocked.Increment(ref moved);
                    }

                    entry.Buffer.Dispose();

                    if (array.AsSpan().ContainsAnyExcept((byte)0))
                    {
                        Interlocked.Increment(ref notWiped);
                    }
                }

                for (var i = 0; i < 400; i++)
                {
                    var seed = (thread * 10_000) + i;
                    var buffer = SafeByteArray.Create(Length);

                    TestThreads.Fill(buffer.Span, seed);
                    alive.Enqueue((buffer, seed));

                    // 32 buffers of this thread live at one time
                    if (alive.Count == 32)
                    {
                        Retire(alive.Dequeue());
                    }
                }

                while (alive.Count > 0)
                {
                    Retire(alive.Dequeue());
                }
            });

            // Assert
            Assert.Equal(0, shared);
            Assert.Equal(0, moved);
            Assert.Equal(0, notWiped);
        }

        [Fact]
        public void ManyThreads_Should_CopyAndOwn_EachIntoAnArrayOfItsOwn()
        {
            // Arrange
            var wrong = 0;
            var moved = 0;
            var sourceChanged = 0;
            var freshNotWiped = 0;
            var foreignBuffers = 0;

            // Act
            TestThreads.Run(Threads, thread =>
            {
                // the ledger of this flow gets the buffers of this thread and of no other
                using var ledger = SecretBufferLedger.Start();

                var mine = new List<byte[]>();

                for (var i = 0; i < 300; i++)
                {
                    var source = TestThreads.Pattern(Length, (thread * 10_000) + i);
                    var expected = (byte[])source.Clone();
                    var fresh = (byte[])source.Clone();

                    var copy = SecretBytes.Copy(source);
                    var owned = SecretBytes.Own(fresh);
                    var zeros = SecretBytes.Allocate(Length);

                    mine.Add(copy);
                    mine.Add(owned);
                    mine.Add(zeros);

                    if (!copy.AsSpan().SequenceEqual(expected) || !owned.AsSpan().SequenceEqual(expected) || zeros.AsSpan().ContainsAnyExcept((byte)0))
                    {
                        Interlocked.Increment(ref wrong);
                    }

                    if (!NeverMoves(copy) || !NeverMoves(owned) || !NeverMoves(zeros))
                    {
                        Interlocked.Increment(ref moved);
                    }

                    // Copy leaves its source, and Own wipes the array that it took
                    if (!source.AsSpan().SequenceEqual(expected))
                    {
                        Interlocked.Increment(ref sourceChanged);
                    }

                    if (fresh.AsSpan().ContainsAnyExcept((byte)0))
                    {
                        Interlocked.Increment(ref freshNotWiped);
                    }
                }

                var seen = ledger.Buffers;

                if (seen.Count != mine.Count || seen.Where((buffer, n) => !ReferenceEquals(buffer, mine[n])).Any())
                {
                    Interlocked.Increment(ref foreignBuffers);
                }
            });

            // Assert
            Assert.Equal(0, wrong);
            Assert.Equal(0, moved);
            Assert.Equal(0, sourceChanged);
            Assert.Equal(0, freshNotWiped);

            // Assert: the tests that read "all buffers of one operation" rely on this while other tests allocate
            Assert.Equal(0, foreignBuffers);
        }
    }
}
