using System.Collections.Concurrent;
using DevOnBike.Heimdall.Primitives;

namespace DevOnBike.Security.Tests
{
    /// <summary>
    /// <see cref="SecretVault"/> and <see cref="SealedSecret"/> under several threads: threads that seal and read at
    /// one time, <c>Dispose</c> of the vault during seals, and the end of one secret beside the readers of the others.
    /// Every seal and every read opens the pages of the one master key, so these tests are also a load on the reader
    /// count of the <see cref="ProtectedSecret"/> behind the vault, with its real pages.
    /// </summary>
    public sealed class SecretVaultThreadTests
    {
        private const int Length = 40;

        [Fact]
        public void ManyThreads_Should_SealAndRead_AtOneTime()
        {
            // Arrange
            const int threads = 8;
            const int perThread = 150;

            using var vault = SecretVault.Create();

            var secrets = new SealedSecret[threads * perThread];
            var wrong = 0;

            // the two ways to read, in turn; a slot that its thread did not fill yet is left out
            void Check(int slot, byte[] buffer)
            {
                var secret = Volatile.Read(ref secrets[slot]);

                if (secret is null)
                {
                    return;
                }

                var expected = TestThreads.Pattern(Length, slot);
                bool right;

                if (slot % 2 == 0)
                {
                    right = secret.Expose(expected, static (bytes, e) => bytes.SequenceEqual(e));
                }
                else
                {
                    secret.WriteSecretIntoBuffer(new ArraySegment<byte>(buffer));
                    right = buffer.AsSpan().SequenceEqual(expected);
                }

                if (!right)
                {
                    Interlocked.Increment(ref wrong);
                }
            }

            // Act
            TestThreads.Run(threads, thread =>
            {
                var buffer = new byte[Length];

                for (var i = 0; i < perThread; i++)
                {
                    var slot = (thread * perThread) + i;

                    var secret = i % 2 == 0
                        ? vault.Seal(Length, slot, static (bytes, seed) => TestThreads.Fill(bytes, seed))
                        : vault.Seal(TestThreads.Pattern(Length, slot));

                    Volatile.Write(ref secrets[slot], secret);

                    // its own secret, and the secret that the next thread seals at about this moment
                    Check(slot, buffer);
                    Check((((thread + 1) % threads) * perThread) + i, buffer);
                }
            });

            // Assert: no reader got the bytes of another secret
            Assert.Equal(0, wrong);

            // Assert: every record has a salt of its own, so no two records have one key and one nonce
            Assert.All(secrets, Assert.NotNull);
            Assert.Equal(secrets.Length, secrets.Select(x => Convert.ToHexString(x.Record, 0, 32)).Distinct().Count());

            // Assert: every secret still reads after the load
            var copy = new byte[Length];

            for (var slot = 0; slot < secrets.Length; slot++)
            {
                secrets[slot].WriteSecretIntoBuffer(new ArraySegment<byte>(copy));

                Assert.Equal(TestThreads.Pattern(Length, slot), copy);
            }
        }

        [Fact]
        public void Dispose_DuringSeals_Should_GiveASecretOrObjectDisposed()
        {
            for (var round = 0; round < 20; round++)
            {
                // Arrange
                var vault = SecretVault.Create();
                var made = new ConcurrentBag<SealedSecret>();
                var wanted = 4 * (round + 1);
                var refused = 0;
                var wrong = 0;
                var over = 0;
                var sealedAfterDispose = 0;

                // Act: Dispose comes while four threads seal. CryptographicException, InvalidOperationException or a
                // record under a master key of zeros would be a defect: the helper fails the test for every exception
                // that leaves a thread.
                TestThreads.Run(
                    4,
                    thread =>
                    {
                        var expected = TestThreads.Pattern(Length, thread);

                        // A thread seals until the vault refuses it. No count of seals ends it: a count that the
                        // threads reach before the thread with Dispose runs makes the test fail without a defect.
                        // A seal that starts after Dispose returned and is not refused is the defect, and it ends
                        // the thread.
                        for (var i = 0; ; i++)
                        {
                            var late = Volatile.Read(ref over) == 1;

                            try
                            {
                                var secret = i % 2 == 0
                                    ? vault.Seal(expected)
                                    : vault.Seal(Length, thread, static (bytes, seed) => TestThreads.Fill(bytes, seed));

                                made.Add(secret);

                                // a secret that Seal returned holds the bytes, unless Dispose came after the seal
                                if (!secret.Expose(expected, static (bytes, e) => bytes.SequenceEqual(e)))
                                {
                                    Interlocked.Increment(ref wrong);
                                }

                                if (late)
                                {
                                    Interlocked.Increment(ref sealedAfterDispose);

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
                        SpinWait.SpinUntil(() => made.Count >= wanted, TimeSpan.FromSeconds(30));

                        try
                        {
                            vault.Dispose();
                        }
                        finally
                        {
                            Volatile.Write(ref over, 1);
                        }
                    });

                // Assert: each thread sealed until the vault refused it
                Assert.Equal(0, wrong);
                Assert.Equal(0, sealedAfterDispose);
                Assert.Equal(4, refused);
                Assert.True(made.Count >= wanted, "Dispose came before the threads sealed");

                // Assert: no secret of the vault reads after it
                Assert.All(made, secret => Assert.Throws<ObjectDisposedException>(() => secret.Expose(0, static (bytes, _) => bytes.Length)));
                Assert.Throws<ObjectDisposedException>(() => vault.SealRandom(Length));
            }
        }

        [Fact]
        public void TheEndOfOneSecret_Should_NotDisturbTheReadersOfTheOthers()
        {
            // Arrange
            const int readers = 4;
            const int churners = 2;
            const int churns = 400;

            using var vault = SecretVault.Create();

            var expected = Enumerable.Range(0, 8).Select(i => TestThreads.Pattern(Length, 500 + i)).ToArray();
            var kept = expected.Select(x => vault.Seal(x)).ToArray();
            var wrong = 0;
            var churned = 0;

            // Act: four threads read the secrets that stay, two threads make and end other secrets of the same vault
            TestThreads.Run(readers + churners, thread =>
            {
                if (thread < readers)
                {
                    for (var i = 0; i < 1500; i++)
                    {
                        var n = (i + thread) % kept.Length;

                        if (!kept[n].Expose(expected[n], static (bytes, e) => bytes.SequenceEqual(e)))
                        {
                            Interlocked.Increment(ref wrong);
                        }
                    }

                    return;
                }

                for (var i = 0; i < churns; i++)
                {
                    var secret = vault.SealRandom(Length);

                    Assert.Equal(Length, secret.Expose(0, static (bytes, _) => bytes.Length));

                    secret.Dispose();

                    Assert.Throws<ObjectDisposedException>(() => secret.Expose(0, static (bytes, _) => bytes.Length));

                    Interlocked.Increment(ref churned);
                }
            });

            // Assert
            Assert.Equal(0, wrong);
            Assert.Equal(churners * churns, churned);

            for (var n = 0; n < kept.Length; n++)
            {
                Assert.True(kept[n].Expose(expected[n], static (bytes, e) => bytes.SequenceEqual(e)));
            }
        }
    }
}
