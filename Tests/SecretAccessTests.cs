using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using DevOnBike.Heimdall.Primitives;

namespace DevOnBike.Security.Tests
{
    /// <summary>
    /// The read in the form of a <c>using</c>: <see cref="ProtectedSecret.Open"/> and <see cref="SealedSecret.Open"/>.
    /// The tests of the reader count use <see cref="CountingSecretStore"/>, where a store that closes under a reader
    /// is a failed assertion; with the real store the same defect stops the process.
    /// </summary>
    public sealed class SecretAccessTests
    {
        private static readonly byte[] Secret = TestThreads.Pattern(48, 7001);

        [Fact]
        public void Open_Should_GiveTheSecret_AndCloseTheStore_WhenTheReadEnds()
        {
            // Arrange
            var store = new CountingSecretStore((byte[])Secret.Clone());
            using var secret = new ProtectedSecret(store, Secret.Length);

            // Act
            using (var access = secret.Open())
            {
                // Assert: open for the time of the read, with the bytes of the secret
                Assert.True(store.IsOpen);
                Assert.True(access.Span.SequenceEqual(Secret));
                Assert.Equal(Secret.Length, access.Length);
            }

            Assert.False(store.IsOpen);
            Assert.Equal(1, store.Opened);
            Assert.Equal(1, store.Closed);
            Assert.Equal(0, store.ReadsOfAClosedStore);
        }

        [Fact]
        public void ASecondDispose_AndTheDisposeOfACopy_Should_NotEndTheReadOfAnotherValue()
        {
            // Arrange
            var store = new CountingSecretStore((byte[])Secret.Clone());
            using var secret = new ProtectedSecret(store, Secret.Length);

            var first = secret.Open();
            var second = secret.Open();
            var copy = first;

            // Act: one read is ended three times
            first.Dispose();
            copy.Dispose();
            first.Dispose();

            // Assert: the other read is still open, and it reads the secret
            Assert.True(store.IsOpen);
            Assert.Equal(0, store.Closed);
            Assert.True(second.Span.SequenceEqual(Secret));

            second.Dispose();
            second.Dispose();

            Assert.False(store.IsOpen);
            Assert.Equal(1, store.Opened);
            Assert.Equal(1, store.Closed);
            Assert.Equal(0, store.ReadsOfAClosedStore);

            // Assert: the count is right after all of that, so a new read opens and closes the store once more
            secret.Expose(0, static (ReadOnlySpan<byte> _, int _) => { });

            Assert.Equal(2, store.Opened);
            Assert.Equal(2, store.Closed);
        }

        [Fact]
        public void AnOpenRead_And_Expose_Should_ShareOneOpening()
        {
            // Arrange
            var store = new CountingSecretStore((byte[])Secret.Clone());
            using var secret = new ProtectedSecret(store, Secret.Length);

            // Act
            using (var access = secret.Open())
            {
                var same = secret.Expose(0, static (bytes, _) => bytes.ToArray().AsSpan().SequenceEqual(Secret));

                // Assert: the end of the inner read did not close the store under the outer one
                Assert.True(same);
                Assert.True(store.IsOpen);
                Assert.True(access.Span.SequenceEqual(Secret));
            }

            Assert.Equal(1, store.Opened);
            Assert.Equal(1, store.Closed);
        }

        [Fact]
        public void Dispose_OfTheSecret_UnderAnOpenRead_Should_ReleaseTheStore_WhenThatReadEnds()
        {
            // Arrange
            var store = new CountingSecretStore((byte[])Secret.Clone());
            var secret = new ProtectedSecret(store, Secret.Length);
            var access = secret.Open();

            // Act
            secret.Dispose();

            // Assert: the read still has the secret, and no new read starts
            Assert.Equal(0, store.Disposed);
            Assert.True(access.Span.SequenceEqual(Secret));
            Assert.Throws<ObjectDisposedException>(() => { using var late = secret.Open(); });

            access.Dispose();

            Assert.Equal(1, store.Disposed);
            Assert.Equal(0, store.Closed);

            // a second end of the read releases nothing twice
            access.Dispose();

            Assert.Equal(1, store.Disposed);
        }

        [Fact]
        public void Open_Should_ChangeNothing_WhenTheSystemRefusesThePages()
        {
            // Arrange
            var store = new CountingSecretStore((byte[])Secret.Clone()) { FailTheNextOpenWith = new InvalidOperationException("refused") };
            using var secret = new ProtectedSecret(store, Secret.Length);

            // Act
            Assert.Throws<InvalidOperationException>(() => { using var refused = secret.Open(); });

            // Assert: no reader is counted, so the next read opens the store and its end closes it
            Assert.False(store.IsOpen);

            using (var access = secret.Open())
            {
                Assert.True(store.IsOpen);
                Assert.True(access.Span.SequenceEqual(Secret));
            }

            Assert.False(store.IsOpen);
            Assert.Equal(store.Opened, store.Closed);
        }

        [Fact]
        public void TheDisposeOfACopy_Should_EndTheRead_ForEveryCopy()
        {
            // Arrange
            var store = new CountingSecretStore((byte[])Secret.Clone());
            using var secret = new ProtectedSecret(store, Secret.Length);
            using var vault = SecretVault.Create();
            using var sealedSecret = vault.Seal(Secret);

            var access = secret.Open();
            var copy = access;
            var sealedAccess = sealedSecret.Open();
            var sealedCopy = sealedAccess;

            // Act
            copy.Dispose();
            sealedCopy.Dispose();

            // Assert: a copy is the same read, so the first value has no open store and no secret any more
            Assert.False(store.IsOpen);
            Assert.Equal(1, store.Closed);
            Assert.Equal(-1, sealedAccess.Span.IndexOfAnyExcept((byte)0));

            access.Dispose();
            sealedAccess.Dispose();

            Assert.Equal(1, store.Closed);
        }

        [Fact]
        public void AReadThatNobodyEnded_Should_KeepTheStoreOpen_AlsoAfterTheDisposeOfTheSecret()
        {
            // Arrange
            var store = new CountingSecretStore((byte[])Secret.Clone());
            var secret = new ProtectedSecret(store, Secret.Length);

            // Act: the read is never ended (this secret stays in memory until the test process ends)
            var span = secret.Open().Span;

            secret.Dispose();

            // Assert: the defect of the caller is a secret that stays open, never a store that goes back under a span
            Assert.True(store.IsOpen);
            Assert.Equal(0, store.Closed);
            Assert.Equal(0, store.Disposed);
            Assert.True(span.SequenceEqual(Secret));
        }

        [Fact]
        public void AReadThatNobodyEnded_Should_KeepItsSecretAlive()
        {
            // Arrange: nothing of this method holds the secret, only a span over its bytes
            var seen = new List<WeakReference>();
            var span = OpenAndForget(seen);

            // Act
            Collect();

            // Assert: without a reference the finalizer of the store would wipe and free the memory under the span
            Assert.True(seen[0].IsAlive, "a secret with an open read was collected");
            Assert.True(span.SequenceEqual(Secret));
        }

        [Theory]
        [InlineData(false)]
        [InlineData(true)]
        public void ASecretWithoutAnOpenRead_Should_BeCollected(bool theSystemRefusesThePages)
        {
            // Arrange: two reads that end, or one that the system refuses
            var seen = new List<WeakReference>();

            OpenAndEnd(seen, theSystemRefusesThePages);

            // Act
            Collect();

            // Assert: the library holds a secret for the time of an open read only
            Assert.False(seen[0].IsAlive, "the library still holds a secret that has no open read");
        }

        [Fact]
        public void TheDefaultValue_Should_BeEmpty_AndEndNothing()
        {
            // Arrange
            var nothing = default(SecretAccess);

            // Act, Assert
            Assert.Equal(0, nothing.Length);
            Assert.True(nothing.Span.IsEmpty);

            nothing.Dispose();
        }

        [Theory]
        [InlineData(false)]
        [InlineData(true)]
        public void Open_OfTheRealStore_Should_GiveTheSecret_AndRefuseAfterDispose(bool noAccessAtRest)
        {
            // Arrange
            var secret = ProtectedSecret.Create(Secret, new ProtectedSecretOptions { NoAccessAtRest = noAccessAtRest });

            // Act: two reads at one time, ended in the order of their start
            var first = secret.Open();
            var second = secret.Open();

            Assert.True(first.Span.SequenceEqual(Secret));

            first.Dispose();

            // Assert: the pages are still open for the second read
            Assert.True(second.Span.SequenceEqual(Secret));

            second.Dispose();
            secret.Dispose();

            Assert.Throws<ObjectDisposedException>(() => { using var late = secret.Open(); });
        }

        [Fact]
        public void Open_OfASealedSecret_Should_GiveTheSecret_AndWipeItsCopy_WhenTheReadEnds()
        {
            // Arrange
            using var vault = SecretVault.Create();
            using var secret = vault.Seal(Secret);
            using var ledger = SecretBufferLedger.Start();

            // Act
            using (var access = secret.Open())
            {
                // Assert
                Assert.True(access.Span.SequenceEqual(Secret));
                Assert.Equal(Secret.Length, access.Length);

                // the copy exists now, and it is not wiped yet
                Assert.Contains(ledger.NotWiped([]), buffer => buffer.AsSpan().SequenceEqual(Secret));
            }

            Assert.NotEmpty(ledger.Buffers);
            Assert.Empty(ledger.NotWiped([]));
        }

        [Fact]
        public void Open_OfASealedSecret_OnManyThreads_Should_GiveEachThreadTheSecret()
        {
            // Arrange
            using var vault = SecretVault.Create();
            using var secret = vault.Seal(Secret);
            var wrong = 0;

            // Act: each read has a buffer of its own, so the wipe at the end of one read does not reach another
            TestThreads.Run(8, _ =>
            {
                for (var i = 0; i < 200; i++)
                {
                    using var access = secret.Open();

                    var before = access.Span.SequenceEqual(Secret);

                    Thread.Yield();

                    if (!before || !access.Span.SequenceEqual(Secret))
                    {
                        Interlocked.Increment(ref wrong);
                    }
                }
            });

            // Assert
            Assert.Equal(0, wrong);
        }

        [Fact]
        public void Open_OfASealedSecret_Should_GiveEachReadACopyOfItsOwn()
        {
            // Arrange
            using var vault = SecretVault.Create();
            using var secret = vault.Seal(Secret);

            // Act
            var first = secret.Open();
            var second = secret.Open();

            first.Dispose();

            // Assert: the end of one read wiped its copy only
            Assert.True(second.Span.SequenceEqual(Secret));

            second.Dispose();
        }

        [Fact]
        public void Open_OfASealedSecret_Should_Refuse_ADisposedSecret_ADisposedVault_AndADamagedRecord()
        {
            // Arrange
            var vault = SecretVault.Create();
            var disposed = vault.Seal(Secret);
            var damaged = vault.Seal(Secret);
            var orphan = vault.Seal(Secret);

            disposed.Dispose();
            damaged.Record[60] ^= 1;

            // Act, Assert
            Assert.Throws<ObjectDisposedException>(() => { using var access = disposed.Open(); });
            Assert.ThrowsAny<CryptographicException>(() => { using var access = damaged.Open(); });

            vault.Dispose();

            Assert.Throws<ObjectDisposedException>(() => { using var access = orphan.Open(); });
        }

        // The helpers are not inlined: a local of a method that returned holds nothing, also in a build without
        // optimization, where a local lives until the end of its method.
        [MethodImpl(MethodImplOptions.NoInlining)]
        private static ReadOnlySpan<byte> OpenAndForget(List<WeakReference> seen)
        {
            var secret = new ProtectedSecret(new CountingSecretStore((byte[])Secret.Clone()), Secret.Length);

            seen.Add(new WeakReference(secret));

            return secret.Open().Span;
        }

        [MethodImpl(MethodImplOptions.NoInlining)]
        private static void OpenAndEnd(List<WeakReference> seen, bool theSystemRefusesThePages)
        {
            var store = new CountingSecretStore((byte[])Secret.Clone());
            var secret = new ProtectedSecret(store, Secret.Length);

            seen.Add(new WeakReference(secret));

            if (theSystemRefusesThePages)
            {
                store.FailTheNextOpenWith = new InvalidOperationException("refused");

                Assert.Throws<InvalidOperationException>(() => { using var refused = secret.Open(); });

                return;
            }

            using var first = secret.Open();
            using var second = secret.Open();

            Assert.True(first.Span.SequenceEqual(second.Span));
        }

        private static void Collect()
        {
            for (var i = 0; i < 3; i++)
            {
                GC.Collect();
                GC.WaitForPendingFinalizers();
            }
        }
    }
}
