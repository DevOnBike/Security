using DevOnBike.Heimdall.Primitives;

namespace DevOnBike.Security.Tests
{
    /// <summary>
    /// <see cref="ProtectedSecret"/> under several threads: every way to read at one time, <c>Dispose</c> from
    /// several threads, <c>Dispose</c> during reads of the real pages, and secrets that several threads make at one
    /// time.
    ///
    /// <para>The tests with <see cref="CountingSecretStore"/> turn a defect of the reader count into a failed
    /// assertion. The tests with the real store have no such safety: there the same defect is a read of pages that
    /// are closed or given back, which stops the test process. That is also a failed run, with a worse message.</para>
    ///
    /// <para>A race test proves little by one green run. Each test here failed when one of these defects was put into
    /// the class (the <c>mutate</c> skill, 2027-01-02): the lock taken out of <c>Enter</c>, of <c>Leave</c> or of
    /// <c>Dispose</c>, a store that closes or goes back under a reader, a reader that does not leave after an
    /// exception, and a disposed secret that refuses nobody.</para>
    /// </summary>
    public sealed class ProtectedSecretThreadTests
    {
        private const int Threads = 8;

        [Fact]
        public void EveryReadPath_OnManyThreads_Should_FindTheStoreOpen_AndLeaveItClosed()
        {
            // Arrange
            // a multiple of the number of ways, so that each thread takes each way the same number of times
            const int rounds = 1998;
            const int ways = 6;

            var bytes = TestThreads.Pattern(48, 1);
            var store = new CountingSecretStore((byte[])bytes.Clone());
            var secret = new ProtectedSecret(store, bytes.Length);
            var wrong = 0;
            var closedUnderAReader = 0;
            var thrown = 0;

            // open at the start of the read and still open at its end, with the bytes of the secret
            void Read(ReadOnlySpan<byte> read)
            {
                var before = store.IsOpen;

                if (!read.SequenceEqual(bytes))
                {
                    Interlocked.Increment(ref wrong);
                }

                Thread.Yield();

                if (!before || !store.IsOpen)
                {
                    Interlocked.Increment(ref closedUnderAReader);
                }
            }

            // Act: the six ways into the secret, mixed, so that the count goes up and down between all of them
            TestThreads.Run(Threads, thread =>
            {
                var copy = new byte[bytes.Length];

                for (var i = 0; i < rounds; i++)
                {
                    switch ((i + thread) % ways)
                    {
                        case 0:
                            secret.Expose(0, (read, _) =>
                            {
                                Read(read);

                                return read.Length;
                            });
                            break;

                        case 1:
                            secret.Expose(0, (ReadOnlySpan<byte> read, int _) => { Read(read); });
                            break;

                        case 2:
                            secret.WriteSecretIntoBuffer(new ArraySegment<byte>(copy));

                            if (!copy.AsSpan().SequenceEqual(bytes))
                            {
                                Interlocked.Increment(ref wrong);
                            }

                            break;

                        case 3:
                        {
                            // the read in the form of a using: its end must count as the end of one reader
                            using var access = secret.Open();

                            Read(access.Span);

                            break;
                        }

                        case 4:
                            // a read inside a read: the end of the inner one must not close the store under the outer one
                            secret.Expose(0, (ReadOnlySpan<byte> outer, int _) =>
                            {
                                secret.Expose(0, (ReadOnlySpan<byte> inner, int _) => { Read(inner); });
                                Read(outer);
                            });
                            break;

                        default:
                            // a reader that throws leaves the secret like every other reader
                            try
                            {
                                secret.Expose(0, (ReadOnlySpan<byte> read, int _) =>
                                {
                                    Read(read);

                                    throw new InvalidDataException("the reader failed");
                                });
                            }
                            catch (InvalidDataException)
                            {
                                Interlocked.Increment(ref thrown);
                            }

                            break;
                    }
                }
            });

            // Assert: no reader saw a closed store or other bytes
            Assert.Equal(0, wrong);
            Assert.Equal(0, closedUnderAReader);
            Assert.Equal(0, store.ReadsOfAClosedStore);
            Assert.Equal(Threads * rounds / ways, thrown);

            // Assert: every opening has its closing, so no reader is still counted
            Assert.True(store.Opened > 0);
            Assert.Equal(store.Opened, store.Closed);
            Assert.False(store.IsOpen);
            Assert.Equal(0, store.Disposed);

            secret.Dispose();

            Assert.Equal(1, store.Disposed);
        }

        [Fact]
        public void Dispose_FromManyThreads_Should_ReleaseTheStoreOnce()
        {
            for (var round = 0; round < 400; round++)
            {
                // Arrange
                var bytes = TestThreads.Pattern(32, round);
                var store = new CountingSecretStore(bytes);
                var secret = new ProtectedSecret(store, bytes.Length);

                if (round % 2 == 0)
                {
                    // Act: six threads call Dispose at the same moment
                    TestThreads.Run(6, _ => secret.Dispose());
                }
                else if (round % 4 == 1)
                {
                    // Act: the same inside a read. The release waits for the reader, and no Dispose blocks
                    var inside = secret.Expose(0, (_, _) =>
                    {
                        TestThreads.Run(6, _ => secret.Dispose());

                        return (store.Disposed, store.IsOpen);
                    });

                    Assert.Equal((0, true), inside);
                }
                else
                {
                    // Act: the same under a read in the form of a using, while other threads end reads of their own
                    var access = secret.Open();
                    var others = new long[6];

                    TestThreads.Run(6, thread =>
                    {
                        try
                        {
                            using var own = secret.Open();

                            Interlocked.Increment(ref others[thread]);
                        }
                        catch (ObjectDisposedException)
                        {
                        }

                        secret.Dispose();
                    });

                    Assert.Equal((0, true), (store.Disposed, store.IsOpen));
                    Assert.True(access.Span.SequenceEqual(bytes));

                    access.Dispose();
                }

                // Assert: a second release of real pages gives back memory that can belong to another secret
                Assert.Equal(1, store.Disposed);
                Assert.Equal(0, store.ReadsOfAClosedStore);
                Assert.Throws<ObjectDisposedException>(() => secret.Expose(0, static (read, _) => read.Length));
            }
        }

        [Theory]
        [InlineData(true)]
        [InlineData(false)]
        public void Dispose_DuringReads_OfTheRealStore_Should_GiveTheSecretOrObjectDisposed(bool noAccessAtRest)
        {
            var options = new ProtectedSecretOptions { NoAccessAtRest = noAccessAtRest };
            var roundsWithARace = 0;

            for (var round = 0; round < 10; round++)
            {
                // Arrange
                var expected = TestThreads.Pattern(64, 100 + round);
                var secret = ProtectedSecret.Create(expected, options);
                var address = secret.Address;
                var wanted = 20 * (round + 1);
                var read = 0;
                var refused = 0;
                var wrong = 0;
                var over = 0;
                var readAfterDispose = 0;

                if (address != 0)
                {
                    SecretPagesLedger.Forget(address);
                }

                // Act: Dispose comes while four threads read the pages
                TestThreads.Run(
                    4,
                    _ =>
                    {
                        // A thread reads until the secret refuses it. No count of reads ends it: on one processor
                        // four threads made 200,000 reads each before the thread with Dispose ran once. A read that
                        // starts after Dispose returned and is not refused is the defect, and it ends the thread.
                        for (var i = 0; ; i++)
                        {
                            var late = Volatile.Read(ref over) == 1;

                            try
                            {
                                // one read with a delegate, the next in the form of a using
                                bool same;

                                if (i % 2 == 0)
                                {
                                    same = secret.Expose(expected, static (bytes, e) => bytes.SequenceEqual(e));
                                }
                                else
                                {
                                    using var access = secret.Open();

                                    same = access.Span.SequenceEqual(expected);
                                }

                                if (!same)
                                {
                                    Interlocked.Increment(ref wrong);
                                }

                                Interlocked.Increment(ref read);

                                if (late)
                                {
                                    Interlocked.Increment(ref readAfterDispose);

                                    return;
                                }
                            }
                            catch (ObjectDisposedException)
                            {
                                Interlocked.Increment(ref refused);

                                return;
                            }
                        }
                    },
                    () =>
                    {
                        SpinWait.SpinUntil(() => Volatile.Read(ref read) >= wanted, TimeSpan.FromSeconds(30));

                        try
                        {
                            secret.Dispose();
                        }
                        finally
                        {
                            Volatile.Write(ref over, 1);
                        }
                    });

                // Assert: a reader got the secret or the refusal, and after Dispose every reader was refused
                Assert.Equal(0, wrong);
                Assert.Equal(0, readAfterDispose);
                Assert.Equal(4, refused);
                Assert.Throws<ObjectDisposedException>(() => secret.Expose(0, static (bytes, _) => bytes.Length));

                // Assert: the pages went back after the last reader, and they held zeros then
                if (address != 0)
                {
                    Assert.True(SecretPagesLedger.ReleasedWithZeros(address), "the pages of the secret did not go back with zeros in them");
                }

                if (read >= wanted)
                {
                    roundsWithARace++;
                }
            }

            // without a round in which Dispose met readers at work, the rounds above prove nothing
            Assert.True(roundsWithARace > 0, "in no round of 10 did Dispose come while readers were at work");
        }

        [Fact]
        public void ManyThreads_Should_MakeAndRead_SecretsOfTheirOwn()
        {
            // Arrange: below one page, one page, above one page, several pages
            int[] lengths = [1, 32, 4096, 4097, 20000];
            var wrong = 0;
            var made = 0;

            // Act: each thread makes secrets while the others map, protect and give back pages of their own
            TestThreads.Run(Threads, thread =>
            {
                var held = new Queue<(ProtectedSecret Secret, int Seed)>();

                void Retire((ProtectedSecret Secret, int Seed) entry)
                {
                    using (entry.Secret)
                    {
                        var expected = TestThreads.Pattern(entry.Secret.Length, entry.Seed);

                        if (!entry.Secret.Expose(expected, static (bytes, e) => bytes.SequenceEqual(e)))
                        {
                            Interlocked.Increment(ref wrong);
                        }
                    }
                }

                for (var i = 0; i < 60; i++)
                {
                    var seed = (thread * 1000) + i;
                    var secret = ProtectedSecret.Create(lengths[i % lengths.Length], seed, static (bytes, s) => TestThreads.Fill(bytes, s));

                    held.Enqueue((secret, seed));
                    Interlocked.Increment(ref made);

                    // eight secrets of this thread live at one time, beside those of the other threads
                    if (held.Count == 8)
                    {
                        Retire(held.Dequeue());
                    }
                }

                while (held.Count > 0)
                {
                    Retire(held.Dequeue());
                }
            });

            // Assert: no secret got the bytes or the pages of another one
            Assert.Equal(Threads * 60, made);
            Assert.Equal(0, wrong);
        }
    }
}
