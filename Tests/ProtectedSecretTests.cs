using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using DevOnBike.Heimdall;
using DevOnBike.Heimdall.Cryptography;
using DevOnBike.Heimdall.Primitives;
using DevOnBike.Heimdall.Randomization;
using Microsoft.AspNetCore.DataProtection;

namespace DevOnBike.Security.Tests
{
    /// <summary>
    /// <see cref="ProtectedSecret"/>: the behaviour on every platform, and on Windows and Linux what the operating
    /// system itself says about the pages (the library is not asked). macOS has no such question in these tests: there
    /// the behaviour and <see cref="ProtectedSecret.Protection"/> are all the evidence. Plan: docs/protected-secret-plan.md.
    /// </summary>
    public sealed class ProtectedSecretTests
    {
        private static readonly ProtectedSecretOptions WithoutPages = new() { WithoutSystemPages = true };
        private static readonly ProtectedSecretOptions ReadableAtRest = new() { NoAccessAtRest = false };

        private static bool ThePlatformHasPages => Environment.Is64BitProcess && (OperatingSystem.IsWindows() || OperatingSystem.IsLinux() || OperatingSystem.IsMacOS());

        public static TheoryData<int, bool> LengthsAndStores()
        {
            var rows = new TheoryData<int, bool>();

            // around one page of 4 KB and of 16 KB, and several pages
            foreach (var length in new[] { 1, 16, 32, 4095, 4096, 4097, 16384, 16385, 40000 })
            {
                rows.Add(length, true);
                rows.Add(length, false);
            }

            return rows;
        }

        // ---------------------------------------------------------------- behaviour, all platforms

        [Theory]
        [MemberData(nameof(LengthsAndStores))]
        public void ASecret_Should_GiveBackItsBytes(int length, bool pages)
        {
            // Arrange
            var expected = RandomNumberGenerator.GetBytes(length);
            var options = pages ? null : WithoutPages;

            // Act
            using var fromASpan = ProtectedSecret.Create(expected, options);
            using var fromADelegate = ProtectedSecret.Create(length, expected, static (bytes, source) => source.CopyTo(bytes), options);
            using var random = ProtectedSecret.CreateRandom(length, options);

            // Assert
            foreach (var secret in new[] { fromASpan, fromADelegate })
            {
                Assert.Equal(length, secret.Length);
                Assert.True(secret.Expose(expected, static (bytes, source) => bytes.SequenceEqual(source)));
                Assert.Equal(expected, Copy(secret));
                Assert.Equal(expected, secret.GetBytes());
            }

            Assert.Equal(length, random.Length);
            Assert.Equal(Copy(random), random.Expose(0, static (bytes, _) => bytes.ToArray()));

            if (length >= 16)
            {
                Assert.Contains(Copy(random), b => b != 0);
                Assert.NotEqual(Copy(random), Copy(ProtectedSecret.CreateRandom(length, options)));
            }
        }

        [Theory]
        [InlineData(true)]
        [InlineData(false)]
        public void Create_Should_GiveTheInitializerAnEmptySpanOfTheLength(bool pages)
        {
            var seen = (Length: -1, Zeros: false);

            using var secret = ProtectedSecret.Create(100, 0, (bytes, _) =>
            {
                seen = (bytes.Length, !bytes.ContainsAnyExcept((byte)0));
                bytes.Fill(9);
            }, pages ? null : WithoutPages);

            Assert.Equal((100, true), seen);
            Assert.All(Copy(secret), b => Assert.Equal(9, b));
        }

        [Fact]
        public void Create_Should_RefuseWrongArguments()
        {
            Assert.Throws<ArgumentOutOfRangeException>(() => ProtectedSecret.Create(0, 0, static (_, _) => { }));
            Assert.Throws<ArgumentOutOfRangeException>(() => ProtectedSecret.Create(-1, 0, static (_, _) => { }));
            Assert.Throws<ArgumentOutOfRangeException>(() => ProtectedSecret.CreateRandom(0));

            // the same on a platform without pages, where an array would accept the length 0
            Assert.Throws<ArgumentOutOfRangeException>(() => ProtectedSecret.Create(0, 0, static (_, _) => { }, WithoutPages));
            Assert.Throws<ArgumentOutOfRangeException>(() => ProtectedSecret.Create(-1, 0, static (_, _) => { }, WithoutPages));
            Assert.Throws<ArgumentOutOfRangeException>(() => ProtectedSecret.CreateRandom(0, WithoutPages));

            Assert.Throws<ArgumentNullException>(() => ProtectedSecret.Create<int>(32, 0, null));
            Assert.Throws<ArgumentException>(() => ProtectedSecret.Create(ReadOnlySpan<byte>.Empty));

            using var secret = ProtectedSecret.CreateRandom(32);

            Assert.Throws<ArgumentNullException>(() => secret.Expose<int, int>(0, null));
            Assert.Throws<ArgumentNullException>(() => secret.Expose<int>(0, null));
        }

        [Theory]
        [InlineData(true)]
        [InlineData(false)]
        public void Expose_Should_AlsoTakeAReaderWithoutAResult(bool pages)
        {
            // Arrange
            var expected = RandomNumberGenerator.GetBytes(32);
            var copy = new byte[32];

            var secret = ProtectedSecret.Create(expected, pages ? null : WithoutPages);

            // Act
            secret.Expose(copy, static (bytes, destination) => bytes.CopyTo(destination));

            // Assert
            Assert.Equal(expected, copy);

            // it leaves as the other form does: a disposed secret is released at once
            using var released = SecretPagesLedger.Start();

            secret.Dispose();

            Assert.Throws<ObjectDisposedException>(() => secret.Expose(copy, static (bytes, destination) => bytes.CopyTo(destination)));

            if (secret.Protection.HasFlag(SecretProtection.SystemPages))
            {
                Assert.Single(released.Released);
            }
        }

        [Theory]
        [InlineData(true)]
        [InlineData(false)]
        public void WriteSecretIntoBuffer_Should_RefuseABufferOfAnotherLength(bool pages)
        {
            // Arrange
            var expected = RandomNumberGenerator.GetBytes(32);

            using var secret = ProtectedSecret.Create(expected, pages ? null : WithoutPages);

            // Act, Assert
            Assert.Throws<ArgumentException>(() => secret.WriteSecretIntoBuffer(new ArraySegment<byte>(new byte[31])));
            Assert.Throws<ArgumentException>(() => secret.WriteSecretIntoBuffer(new ArraySegment<byte>(new byte[33])));
            Assert.Throws<ArgumentException>(() => secret.WriteSecretIntoBuffer(default));

            // a part of a larger array: only that part is written
            var larger = new byte[40];

            larger.AsSpan().Fill(0xEE);
            secret.WriteSecretIntoBuffer(new ArraySegment<byte>(larger, 4, 32));

            Assert.Equal(expected, larger[4..36]);
            Assert.All(larger[..4].Concat(larger[36..]), b => Assert.Equal(0xEE, b));
        }

        [Fact]
        public void ASecret_Should_BeAKeyForThePrimitives()
        {
            // Arrange
            var key = RandomNumberGenerator.GetBytes(32);
            var data = RandomNumberGenerator.GetBytes(300);
            var aesGcm = new MicrosoftAesGcm(new DefaultRandom());
            var xChaCha = new BouncyCastleXChaCha20Poly1305(new DefaultRandom());

            using var secret = ProtectedSecret.Create(key);
            using var reference = new Secret(key);

            // Act, Assert: each holder reads what was made with the other one
            Assert.Equal(data, aesGcm.Decrypt(secret, aesGcm.Encrypt(reference, data)));
            Assert.Equal(data, aesGcm.Decrypt(reference, aesGcm.Encrypt(secret, data)));
            Assert.Equal(data, xChaCha.Decrypt(secret, xChaCha.Encrypt(reference, data)));
            Assert.Equal(data, xChaCha.Decrypt(reference, xChaCha.Encrypt(secret, data)));
        }

        [Theory]
        [InlineData(true)]
        [InlineData(false)]
        public void ASecret_Should_RefuseEveryUse_AfterDispose(bool pages)
        {
            // Arrange
            var secret = ProtectedSecret.CreateRandom(32, pages ? null : WithoutPages);
            var protection = secret.Protection;

            // Act
            secret.Dispose();
            secret.Dispose();

            // Assert
            Assert.Throws<ObjectDisposedException>(() => secret.Expose(0, static (bytes, _) => bytes[0]));
            Assert.Throws<ObjectDisposedException>(() => secret.WriteSecretIntoBuffer(new ArraySegment<byte>(new byte[32])));
            Assert.Throws<ObjectDisposedException>(() => secret.GetBytes());
            Assert.Equal(32, secret.Length);
            Assert.Equal(protection, secret.Protection);
        }

        [Fact]
        public void Dispose_InsideARead_Should_LeaveTheBytesUntilTheReaderReturns()
        {
            // Arrange
            var expected = RandomNumberGenerator.GetBytes(48);

            using var arrays = SecretBufferLedger.Start();
            using var released = SecretPagesLedger.Start();

            foreach (var options in new[] { null, WithoutPages })
            {
                var secret = ProtectedSecret.Create(expected, options);
                var before = released.Released.Count;

                // Act: the reader disposes the secret, and reads it after that. It asks the ledger first: pages that
                // went back must not be read, that would stop the test process.
                var (stillThere, releasedInside) = secret.Expose((secret, expected, released, before), static (bytes, state) =>
                {
                    state.secret.Dispose();

                    var releasedNow = state.released.Released.Count;

                    return (releasedNow == state.before && bytes.SequenceEqual(state.expected), releasedNow);
                });

                // Assert
                Assert.True(stillThere, "the bytes were gone while a reader was inside");
                Assert.Equal(before, releasedInside);
                Assert.Throws<ObjectDisposedException>(() => secret.Expose(0, static (bytes, _) => bytes[0]));

                if (secret.Protection.HasFlag(SecretProtection.SystemPages))
                {
                    Assert.Equal(before + 1, released.Released.Count);
                    Assert.True(released.Released[^1].Zeros);
                }
            }

            // the array of the second secret (of both, where the platform has no pages): wiped when its reader returned
            Assert.Equal(ThePlatformHasPages ? 1 : 2, arrays.Buffers.Count);
            Assert.Empty(arrays.NotWiped());
        }

        [Theory]
        [InlineData(true)]
        [InlineData(false)]
        public void ManyThreads_Should_ReadAtOneTime(bool noAccessAtRest)
        {
            // Arrange
            var expected = RandomNumberGenerator.GetBytes(64);
            var wrong = 0;

            using var secret = ProtectedSecret.Create(expected, new ProtectedSecretOptions { NoAccessAtRest = noAccessAtRest });
            using var start = new Barrier(8);

            // Act: the pages open for the first reader and close after the last one, again and again
            var threads = Enumerable.Range(0, 8).Select(_ => new Thread(() =>
            {
                start.SignalAndWait();

                for (var i = 0; i < 2000; i++)
                {
                    if (!secret.Expose(expected, static (bytes, source) => bytes.SequenceEqual(source)))
                    {
                        Interlocked.Increment(ref wrong);
                    }
                }
            })).ToArray();

            foreach (var thread in threads)
            {
                thread.Start();
            }

            foreach (var thread in threads)
            {
                thread.Join();
            }

            // Assert
            Assert.Equal(0, wrong);
            Assert.Equal(expected, Copy(secret));
        }

        // ---------------------------------------------------------------- the reader count, with a store that counts

        [Fact]
        public void TheStore_Should_OpenForTheFirstReader_AndCloseAfterTheLast()
        {
            // Arrange
            var bytes = RandomNumberGenerator.GetBytes(32);
            var store = new CountingSecretStore(bytes);

            using var secret = new ProtectedSecret(store, bytes.Length);

            // Act: a read inside a read
            var seen = secret.Expose((secret, store), static (_, state) =>
            {
                var inTheOuterRead = (state.store.Opened, state.store.Closed, state.store.IsOpen);
                var inTheInnerRead = state.secret.Expose(state.store, static (_, store) => (store.Opened, store.Closed, store.IsOpen));
                var afterTheInnerRead = (state.store.Opened, state.store.Closed, state.store.IsOpen);

                return (inTheOuterRead, inTheInnerRead, afterTheInnerRead);
            });

            // Assert: one open, and no close before the outer reader returned
            Assert.Equal((1, 0, true), seen.inTheOuterRead);
            Assert.Equal((1, 0, true), seen.inTheInnerRead);
            Assert.Equal((1, 0, true), seen.afterTheInnerRead);
            Assert.Equal((1, 1, false), (store.Opened, store.Closed, store.IsOpen));

            // the other ways to read open and close too
            secret.WriteSecretIntoBuffer(new ArraySegment<byte>(new byte[32]));
            secret.Expose(0, static (_, _) => { });

            Assert.Equal((3, 3, 0, 0), (store.Opened, store.Closed, store.Disposed, store.ReadsOfAClosedStore));

            // a reader that fails leaves as the others do
            Assert.Throws<FormatException>(() => secret.Expose<int, int>(0, static (_, _) => throw new FormatException("the reader failed")));
            Assert.Throws<FormatException>(() => secret.Expose(0, static (_, _) => throw new FormatException("the reader failed")));
            Assert.Equal((5, 5, 0), (store.Opened, store.Closed, store.Disposed));
        }

        [Fact]
        public void ARefusedOpen_Should_LeaveTheReaderCountAsItWas()
        {
            // Arrange
            var bytes = RandomNumberGenerator.GetBytes(32);
            var store = new CountingSecretStore(bytes) { FailTheNextOpenWith = new InvalidOperationException("the system refused") };
            var secret = new ProtectedSecret(store, bytes.Length);
            var called = false;

            // Act: the system refuses once
            Assert.Throws<InvalidOperationException>(() => secret.Expose(0, (_, _) => called = true));

            // Assert: the reader did not run, and no reader is counted. The next read opens the store again ...
            Assert.False(called);
            Assert.Equal(bytes, secret.Expose(0, static (read, _) => read.ToArray()));
            Assert.Equal((1, 1), (store.Opened, store.Closed));

            // ... and Dispose releases at once: a reader that was counted and never left would keep the secret for ever
            secret.Dispose();

            Assert.Equal(1, store.Disposed);
            Assert.Equal(0, store.ReadsOfAClosedStore);
        }

        [Fact]
        public void Dispose_InsideARead_Should_ReleaseTheStore_WhenTheReaderReturns()
        {
            // Arrange
            var bytes = RandomNumberGenerator.GetBytes(32);
            var store = new CountingSecretStore(bytes);
            var secret = new ProtectedSecret(store, bytes.Length);

            // Act
            var inside = secret.Expose((secret, store), static (_, state) =>
            {
                state.secret.Dispose();
                state.secret.Dispose();

                return (state.store.Disposed, state.store.IsOpen);
            });

            // Assert
            Assert.Equal((0, true), inside);
            Assert.Equal((1, 0), (store.Disposed, store.Closed));
            Assert.Throws<ObjectDisposedException>(() => secret.Expose(0, static (_, _) => 0));
            Assert.Equal(1, store.Opened);

            secret.Dispose();

            Assert.Equal(1, store.Disposed);
        }

        [Fact]
        public void Dispose_DuringReads_Should_ReleaseTheStoreOnce_AndAfterTheLastReader()
        {
            // Small on purpose: on a machine with three processors (the macOS runner of CI) 25 rounds with 6 readers took 32 seconds.
            for (var round = 0; round < 10; round++)
            {
                // Arrange
                var bytes = RandomNumberGenerator.GetBytes(32);
                var store = new CountingSecretStore(bytes);
                var secret = new ProtectedSecret(store, bytes.Length);
                var closedUnderAReader = 0;
                var reads = 0;
                var readsOfADisposedSecret = 0;
                var disposeReturned = false;
                Exception unexpected = null;

                using var start = new Barrier(5);

                var threads = Enumerable.Range(0, 4).Select(_ => new Thread(() =>
                {
                    start.SignalAndWait();

                    try
                    {
                        while (true)
                        {
                            // a read that starts after Dispose returned must be refused. Without this exit a secret
                            // that refuses nobody would keep the readers here for ever, and the test would not fail.
                            var afterDispose = Volatile.Read(ref disposeReturned);

                            secret.Expose(store, (_, s) =>
                            {
                                // open at the start of the read, and still open at its end
                                var before = s.IsOpen;

                                Thread.Yield();

                                if (!before || !s.IsOpen)
                                {
                                    Interlocked.Increment(ref closedUnderAReader);
                                }

                                Interlocked.Increment(ref reads);
                            });

                            if (afterDispose)
                            {
                                Interlocked.Increment(ref readsOfADisposedSecret);

                                return;
                            }
                        }
                    }
                    catch (ObjectDisposedException)
                    {
                        // the end of the round
                    }
                    catch (Exception e)
                    {
                        // an exception that leaves a thread stops the test process
                        Volatile.Write(ref unexpected, e);
                    }
                })
                { IsBackground = true }).ToArray();

                foreach (var thread in threads)
                {
                    thread.Start();
                }

                // Act: Dispose while the readers run
                start.SignalAndWait();
                var progress = SpinWait.SpinUntil(() => Volatile.Read(ref reads) > 50 + (round * 20), TimeSpan.FromSeconds(60));

                secret.Dispose();
                Volatile.Write(ref disposeReturned, true);

                var ended = threads.Count(thread => thread.Join(TimeSpan.FromSeconds(60)));

                // Assert
                Assert.True(progress, "the readers did not read");
                Assert.Equal(threads.Length, ended);
                Assert.Null(Volatile.Read(ref unexpected));
                Assert.Equal(0, readsOfADisposedSecret);
                Assert.Equal(0, closedUnderAReader);
                Assert.Equal(0, store.ReadsOfAClosedStore);
                Assert.Equal(1, store.Disposed);
                Assert.False(store.IsOpen);
            }
        }

        // ---------------------------------------------------------------- what the platform gave

        [Fact]
        public void Protection_Should_NameWhatThisPlatformGives()
        {
            using var atRest = ProtectedSecret.CreateRandom(32);
            using var readable = ProtectedSecret.CreateRandom(32, ReadableAtRest);
            using var array = ProtectedSecret.CreateRandom(32, WithoutPages);

            Assert.Equal(SecretProtection.None, array.Protection);

            if (!ThePlatformHasPages)
            {
                Assert.Equal(SecretProtection.None, atRest.Protection);
                Assert.Equal(SecretProtection.None, readable.Protection);

                return;
            }

            const SecretProtection pages = SecretProtection.SystemPages | SecretProtection.GuardPages;

            Assert.Equal(pages | SecretProtection.NoAccessAtRest, atRest.Protection & ~(SecretProtection.LockedInMemory | SecretProtection.ExcludedFromCoreDump));
            Assert.Equal(pages, readable.Protection & ~(SecretProtection.LockedInMemory | SecretProtection.ExcludedFromCoreDump));

            // the mark for a core dump exists on Linux only
            Assert.Equal(OperatingSystem.IsLinux(), atRest.Protection.HasFlag(SecretProtection.ExcludedFromCoreDump));
            Assert.Equal(OperatingSystem.IsLinux(), readable.Protection.HasFlag(SecretProtection.ExcludedFromCoreDump));

            if (!OperatingSystem.IsLinux())
            {
                // Windows does not keep the lock of a page without access, and macOS was not measured: no lock is reported
                Assert.False(atRest.Protection.HasFlag(SecretProtection.LockedInMemory));
            }

            if (OperatingSystem.IsWindows())
            {
                // the first secrets of a process get their lock (44 of 20,000 with the default working set, measured)
                Assert.True(readable.Protection.HasFlag(SecretProtection.LockedInMemory));
            }
        }

        [Fact]
        public void Required_Should_RefuseWhatTheSystemDidNotGive()
        {
            // Arrange
            var options = new ProtectedSecretOptions { WithoutSystemPages = true, Required = SecretProtection.SystemPages | SecretProtection.GuardPages };

            // Act
            var refused = Assert.Throws<InvalidOperationException>(() => ProtectedSecret.CreateRandom(32, options));

            // Assert: the message names what is missing, and only that
            Assert.Contains("SystemPages, GuardPages", refused.Message);
            Assert.DoesNotContain("NoAccessAtRest", refused.Message);

            // what the platform gives is accepted
            using var array = ProtectedSecret.CreateRandom(32, new ProtectedSecretOptions { WithoutSystemPages = true, Required = SecretProtection.None });

            if (ThePlatformHasPages)
            {
                using var pages = ProtectedSecret.CreateRandom(32, new ProtectedSecretOptions { Required = SecretProtection.SystemPages | SecretProtection.GuardPages | SecretProtection.NoAccessAtRest });

                // no access at rest is required and the options turn it off
                Assert.Throws<InvalidOperationException>(() => ProtectedSecret.CreateRandom(32, new ProtectedSecretOptions { NoAccessAtRest = false, Required = SecretProtection.NoAccessAtRest }));
            }

            if (!OperatingSystem.IsLinux())
            {
                Assert.Throws<InvalidOperationException>(() => ProtectedSecret.CreateRandom(32, new ProtectedSecretOptions { Required = SecretProtection.NoAccessAtRest | SecretProtection.LockedInMemory }));
            }
        }

        // ---------------------------------------------------------------- the wipe

        [Fact]
        public void ThePages_Should_HoldZeros_BeforeTheyGoBack()
        {
            if (!ThePlatformHasPages)
            {
                // the array of such a platform is in SecretWipeTests
                Assert.Equal(SecretProtection.None, ProtectedSecret.CreateRandom(32).Protection);

                return;
            }

            using var released = SecretPagesLedger.Start();

            // Dispose
            var secret = ProtectedSecret.Create(RandomNumberGenerator.GetBytes(48));
            var address = secret.Address;

            Assert.Empty(released.Released);

            secret.Dispose();

            Assert.Equal([(address, 48, true)], released.Released);

            // a required protection is missing: the secret is written already
            Assert.Throws<InvalidOperationException>(() => ProtectedSecret.Create(RandomNumberGenerator.GetBytes(20), new ProtectedSecretOptions { NoAccessAtRest = false, Required = SecretProtection.NoAccessAtRest }));
            Assert.Equal(2, released.Released.Count);
            Assert.Equal((20, true), (released.Released[1].Length, released.Released[1].Zeros));

            // the initializer fails after it wrote
            Assert.Throws<FormatException>(() => ProtectedSecret.Create(24, 0, static (bytes, _) =>
            {
                bytes.Fill(7);

                throw new FormatException("the initializer failed");
            }));
            Assert.Equal(3, released.Released.Count);
            Assert.Equal((24, true), (released.Released[2].Length, released.Released[2].Zeros));

            // nobody disposed the secret: the finalizer of the handle does the same
            var lost = CreateAndLose();

            for (var i = 0; i < 10 && SecretPagesLedger.ReleasedWithZeros(lost) == null; i++)
            {
                GC.Collect();
                GC.WaitForPendingFinalizers();
            }

            Assert.True(SecretPagesLedger.ReleasedWithZeros(lost), "the pages of a secret that nobody disposed were not wiped and released");
        }

        [Fact]
        public void TheArray_Should_BeWiped_WhenNobodyDisposedTheSecret()
        {
            using var arrays = SecretBufferLedger.Start();

            CreateAndLose(WithoutPages);

            var array = Assert.Single(arrays.Buffers);

            for (var i = 0; i < 10 && array.AsSpan().ContainsAnyExcept((byte)0); i++)
            {
                GC.Collect();
                GC.WaitForPendingFinalizers();
            }

            Assert.Empty(arrays.NotWiped());
        }

        // ---------------------------------------------------------------- what the operating system says

        [RequiresSystemFact(SystemFeature.PageState)]
        public void ThePages_Should_HaveNoAccess_BetweenTwoReads()
        {
            // Arrange
            using var secret = ProtectedSecret.CreateRandom(32);
            using var readable = ProtectedSecret.CreateRandom(32, ReadableAtRest);

            var address = secret.Address;

            // Assert: at rest
            Assert.Equal(PageState.NoAccess, SecretPagesProbe.StateOf(address));
            Assert.Equal(PageState.ReadOnly, SecretPagesProbe.StateOf(readable.Address));

            // in a read: readable, and never writable
            Assert.Equal(PageState.ReadOnly, secret.Expose(address, static (_, a) => SecretPagesProbe.StateOf(a)));
            Assert.Equal(PageState.ReadOnly, readable.Expose(readable.Address, static (_, a) => SecretPagesProbe.StateOf(a)));

            // after it, and after the other ways to read
            Assert.Equal(PageState.NoAccess, SecretPagesProbe.StateOf(address));

            _ = Copy(secret);

            Assert.Equal(PageState.NoAccess, SecretPagesProbe.StateOf(address));
            Assert.Equal(PageState.ReadOnly, SecretPagesProbe.StateOf(readable.Address));

            // a reader that fails closes the pages too
            Assert.Throws<FormatException>(() => secret.Expose<int, int>(0, static (_, _) => throw new FormatException("the reader failed")));
            Assert.Equal(PageState.NoAccess, SecretPagesProbe.StateOf(address));

            // a read in the form of a using: readable until the last of two reads ends, and never writable
            var first = secret.Open();
            var second = secret.Open();

            Assert.Equal(PageState.ReadOnly, SecretPagesProbe.StateOf(address));

            first.Dispose();
            first.Dispose();

            Assert.Equal(PageState.ReadOnly, SecretPagesProbe.StateOf(address));

            second.Dispose();

            Assert.Equal(PageState.NoAccess, SecretPagesProbe.StateOf(address));

            if (OperatingSystem.IsWindows())
            {
                // what a debugger and a dump writer get
                var copy = new byte[32];

                Assert.False(SecretPagesProbe.TryReadAsAnotherProcessDoes(address, copy));
                Assert.True(secret.Expose((address, copy), static (_, state) => SecretPagesProbe.TryReadAsAnotherProcessDoes(state.address, state.copy)));
                Assert.Equal(Copy(secret), copy);
            }
        }

        [RequiresSystemFact(SystemFeature.PageState)]
        public void ThePages_Should_StayOpen_UntilTheLastReaderReturns()
        {
            using var secret = ProtectedSecret.CreateRandom(32);

            var expected = Copy(secret);

            // Act: a read inside a read; the inner one must not close the pages of the outer one
            var (afterTheInnerRead, stillTheSecret) = secret.Expose((secret, expected), static (bytes, state) =>
            {
                var inner = state.secret.Expose(state.expected, static (innerBytes, source) => innerBytes.SequenceEqual(source));
                var page = SecretPagesProbe.StateOf(state.secret.Address);

                // read the bytes only when the system says that the pages are open: a closed page stops the process
                return (page, inner && page == PageState.ReadOnly && bytes.SequenceEqual(state.expected));
            });

            // Assert
            Assert.Equal(PageState.ReadOnly, afterTheInnerRead);
            Assert.True(stillTheSecret);
            Assert.Equal(PageState.NoAccess, SecretPagesProbe.StateOf(secret.Address));
        }

        [RequiresSystemFact(SystemFeature.PageState)]
        public void ThePages_Should_LieBetweenTwoPagesWithoutAccess()
        {
            var pageSize = Environment.SystemPageSize;

            foreach (var length in new[] { 1, 32, pageSize - 1, pageSize, pageSize + 1, (3 * pageSize) + 5 })
            {
                using var secret = ProtectedSecret.CreateRandom(length, ReadableAtRest);

                var first = secret.Address;
                var afterTheEnd = first + length;
                var dataStart = afterTheEnd - ((length + pageSize - 1) / pageSize * pageSize);

                // the secret ends at the last byte of its pages
                Assert.Equal(0, afterTheEnd % pageSize);

                // its own pages, from the first to the last
                Assert.Equal(PageState.ReadOnly, SecretPagesProbe.StateOf(dataStart));
                Assert.Equal(PageState.ReadOnly, SecretPagesProbe.StateOf(afterTheEnd - 1));

                // the page before and the page after: a read or a write there stops the process
                var closed = OperatingSystem.IsWindows() ? PageState.Reserved : PageState.NoAccess;

                Assert.Equal(closed, SecretPagesProbe.StateOf(dataStart - 1));
                Assert.Equal(closed, SecretPagesProbe.StateOf(dataStart - pageSize));
                Assert.Equal(closed, SecretPagesProbe.StateOf(afterTheEnd));
                Assert.Equal(closed, SecretPagesProbe.StateOf(afterTheEnd + pageSize - 1));
            }
        }

        [RequiresSystemFact(SystemFeature.PageState)]
        public void TheSystem_Should_AgreeWithProtection()
        {
            using var atRest = ProtectedSecret.CreateRandom(32);
            using var readable = ProtectedSecret.CreateRandom(32, ReadableAtRest);

            foreach (var secret in new[] { atRest, readable })
            {
                // inside a read, after a byte was read: Windows answers for a page of the working set only
                var locked = secret.Expose(secret.Address, static (bytes, address) => bytes[0] + bytes[^1] >= 0 && SecretPagesProbe.IsLocked(address));

                Assert.Equal(secret.Protection.HasFlag(SecretProtection.LockedInMemory), locked);

                if (OperatingSystem.IsLinux())
                {
                    Assert.Equal(secret.Protection.HasFlag(SecretProtection.ExcludedFromCoreDump), SecretPagesProbe.HasNoDumpMark(secret.Address));

                    // Linux keeps the lock of a page without access: the same answer at rest
                    Assert.Equal(locked, SecretPagesProbe.IsLocked(secret.Address));
                }
            }
        }

        [Theory]
        [InlineData(0)]
        [InlineData(-1)]
        [InlineData(int.MinValue)]
        public void ThePages_Should_RefuseALengthBelowOne(int length)
        {
            // the place of the secret at the end of its pages is computed from the length
            Assert.Throws<ArgumentOutOfRangeException>(() => SecretPages.Allocate(length));
        }

        [RequiresSystemFact(SystemFeature.MemoryLockOnLinux)]
        public void OnLinux_ASecretAtRest_Should_KeepItsLock()
        {
            // Arrange: the system locks a page for this process (the attribute asked it). Other tests hold locked pages
            // for a short time, and a low limit can be spent at this moment: one more attempt, after the finalizers.
            var secret = ProtectedSecret.CreateRandom(32);

            if (!secret.Protection.HasFlag(SecretProtection.LockedInMemory))
            {
                secret.Dispose();
                GC.Collect();
                GC.WaitForPendingFinalizers();

                secret = ProtectedSecret.CreateRandom(32);
            }

            using (secret)
            {
                // Assert: without access and locked, both in Protection and in the answer of the system
                Assert.True(secret.Protection.HasFlag(SecretProtection.NoAccessAtRest));
                Assert.True(secret.Protection.HasFlag(SecretProtection.LockedInMemory), "the system locks a page for this process, and the secret at rest reports no lock");
                Assert.Equal(PageState.NoAccess, SecretPagesProbe.StateOf(secret.Address));
                Assert.True(SecretPagesProbe.IsLocked(secret.Address));
            }
        }

        // ---------------------------------------------------------------- helpers

        private static byte[] Copy(ProtectedSecret secret)
        {
            var copy = new byte[secret.Length];

            secret.WriteSecretIntoBuffer(new ArraySegment<byte>(copy));

            return copy;
        }

        // Its own method, so that no local of the test keeps the secret alive.
        [MethodImpl(MethodImplOptions.NoInlining)]
        private static nint CreateAndLose(ProtectedSecretOptions options = null)
        {
            var secret = ProtectedSecret.Create(RandomNumberGenerator.GetBytes(40), options);
            var address = secret.Address;

            if (address != 0)
            {
                SecretPagesLedger.Forget(address);
            }

            return address;
        }
    }
}
