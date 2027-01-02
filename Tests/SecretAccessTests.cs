using System.Security.Cryptography;
using DevOnBike.Heimdall.Primitives;

namespace DevOnBike.Security.Tests
{
    /// <summary>
    /// The read of a sealed secret in the form of a <c>using</c>: <see cref="SealedSecret.Open"/>.
    /// </summary>
    public sealed class SecretAccessTests
    {
        private static readonly byte[] Secret = TestThreads.Pattern(48, 7001);

        [Fact]
        public void TheDisposeOfACopy_Should_EndTheRead_ForEveryCopy()
        {
            // Arrange
            using var vault = SecretVault.Create();
            using var secret = vault.Seal(Secret);

            var access = secret.Open();
            var copy = access;

            Assert.True(access.Span.SequenceEqual(Secret));

            // Act
            copy.Dispose();

            // Assert: a copy is the same read, so the first value has no secret any more
            Assert.Equal(Secret.Length, access.Length);
            Assert.Equal(-1, access.Span.IndexOfAnyExcept((byte)0));

            access.Dispose();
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
            first.Dispose(); // a second call is no error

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
    }
}
