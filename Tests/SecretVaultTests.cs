using System.Security.Cryptography;
using DevOnBike.Heimdall;
using DevOnBike.Heimdall.Cryptography;
using DevOnBike.Heimdall.Primitives;
using DevOnBike.Heimdall.Randomization;
using Microsoft.AspNetCore.DataProtection;

namespace DevOnBike.Security.Tests
{
    /// <summary>
    /// <see cref="SecretVault"/> and <see cref="SealedSecret"/>: any number of secrets as encrypted records on the
    /// heap, under one master key in a <see cref="ProtectedSecret"/>. The dump of a process with a vault is in
    /// <see cref="SecretVaultDumpTests"/>, and the wipe of the buffers of one use is in <see cref="SecretWipeTests"/>.
    /// </summary>
    public sealed class SecretVaultTests
    {
        private static readonly byte[] Info = "DevOnBike.Heimdall.SecretVault.v1"u8.ToArray();

        public static TheoryData<int> Lengths() => [1, 16, 32, 33, 4096, 70_000];

        [Theory]
        [MemberData(nameof(Lengths))]
        public void ASealedSecret_Should_GiveBackTheBytesThatWereSealed(int length)
        {
            // Arrange
            var expected = RandomNumberGenerator.GetBytes(length);
            using var vault = SecretVault.Create();

            // Act
            using var fromSpan = vault.Seal(expected);
            using var fromDelegate = vault.Seal(length, expected, static (bytes, source) => source.CopyTo(bytes));
            var copy = new byte[length];

            fromSpan.WriteSecretIntoBuffer(new ArraySegment<byte>(copy));

            // Assert
            Assert.Equal(length, fromSpan.Length);
            Assert.Equal(length, fromDelegate.Length);
            Assert.Equal(expected, copy);
            Assert.True(fromSpan.Expose(expected, static (bytes, e) => bytes.SequenceEqual(e)));
            Assert.True(fromDelegate.Expose(expected, static (bytes, e) => bytes.SequenceEqual(e)));

            var seen = new byte[length];

            fromDelegate.Expose(seen, static (bytes, target) => bytes.CopyTo(target));

            Assert.Equal(expected, seen);
        }

        [Fact]
        public void WriteSecretIntoBuffer_Should_WriteIntoTheSegment_AndNotBesideIt()
        {
            // Arrange
            var expected = RandomNumberGenerator.GetBytes(32);
            using var vault = SecretVault.Create();
            using var secret = vault.Seal(expected);
            var buffer = new byte[40];

            buffer.AsSpan().Fill(0xAA);

            // Act
            secret.WriteSecretIntoBuffer(new ArraySegment<byte>(buffer, 5, 32));

            // Assert
            Assert.Equal(expected, buffer[5..37]);
            Assert.All(buffer[..5], b => Assert.Equal(0xAA, b));
            Assert.All(buffer[37..], b => Assert.Equal(0xAA, b));
        }

        [Fact]
        public void SealRandom_Should_MakeSecretsThatDiffer()
        {
            using var vault = SecretVault.Create();
            using var first = vault.SealRandom(32);
            using var second = vault.SealRandom(32);

            var a = first.Expose(0, static (bytes, _) => bytes.ToArray());
            var b = second.Expose(0, static (bytes, _) => bytes.ToArray());

            Assert.Equal(32, a.Length);
            Assert.NotEqual(a, b);
            Assert.Contains(a, x => x != 0);
        }

        // The record is the only copy of the secret between two uses, so it must not hold the secret.
        [Fact]
        public void TheRecord_Should_NotHoldTheSecret_AndDifferForEachSeal()
        {
            // Arrange
            var secret = RandomNumberGenerator.GetBytes(64);
            using var vault = SecretVault.Create();

            // Act
            using var first = vault.Seal(secret);
            using var second = vault.Seal(secret);

            // Assert
            Assert.Equal(64 + 48, first.Record.Length);
            Assert.True(first.Record.AsSpan().IndexOf(secret.AsSpan(0, 8)) < 0, "the record holds bytes of the secret");
            Assert.NotEqual(first.Record[..32], second.Record[..32]); // the salt
            Assert.NotEqual(first.Record[48..], second.Record[48..]); // so another key, and another ciphertext
        }

        // Known answer: the record is what HKDF-SHA-512 over the whole master key and AES-256-GCM give. HKDF is computed
        // here from its definition (RFC 5869: PRK = HMAC(salt, IKM), T(1) = HMAC(PRK, info || 0x01)), with other calls
        // of the platform than the class uses. It pins the label, the layout of a record and the split of the derived
        // bytes into key and nonce.
        [Fact]
        public void TheRecord_Should_BeHkdfSha512OverTheMasterKey_ThenAes256Gcm()
        {
            // Arrange
            var masterKey = new byte[SecretVault.MasterKeySizeInBytes];

            for (var i = 0; i < masterKey.Length; i++)
            {
                masterKey[i] = (byte)((i * 31) + (i >> 8));
            }

            var data = RandomNumberGenerator.GetBytes(100);
            using var vault = new SecretVault(ProtectedSecret.Create(masterKey));

            // Act
            using var secret = vault.Seal(data);
            var record = secret.Record;

            // Assert
            var pseudorandomKey = HMACSHA512.HashData(record[..32], masterKey);
            byte[] infoAndCounter = [.. Info, 1];
            var derived = HMACSHA512.HashData(pseudorandomKey, infoAndCounter)[..44];
            var tag = new byte[16];
            var ciphertext = new byte[data.Length];

            using (var aes = new AesGcm(derived[..32], 16))
            {
                aes.Encrypt(derived[32..], data, ciphertext, tag);
            }

            Assert.Equal(16 * 1024, SecretVault.MasterKeySizeInBytes);
            Assert.Equal(tag, record[32..48]);
            Assert.Equal(ciphertext, record[48..]);
        }

        [Fact]
        public void EveryDamagedBitOfARecord_Should_BeAnError_AndNeverAnotherSecret()
        {
            // Arrange
            var data = RandomNumberGenerator.GetBytes(24);
            using var vault = SecretVault.Create();
            using var secret = vault.Seal(data);
            var record = secret.Record;

            for (var bit = 0; bit < record.Length * 8; bit++)
            {
                record[bit / 8] ^= (byte)(1 << (bit % 8));

                try
                {
                    // Act
                    var buffer = new byte[data.Length];

                    buffer.AsSpan().Fill(0xAA);

                    Assert.Throws<CryptographicException>(() => secret.Expose(0, static (bytes, _) => bytes.ToArray()));
                    Assert.Throws<CryptographicException>(() => secret.WriteSecretIntoBuffer(new ArraySegment<byte>(buffer)));

                    // Assert: the caller's buffer holds nothing of a wrong decryption
                    Assert.All(buffer, b => Assert.Equal(0, b));
                }
                finally
                {
                    record[bit / 8] ^= (byte)(1 << (bit % 8));
                }
            }

            Assert.True(secret.Expose(data, static (bytes, e) => bytes.SequenceEqual(e)));
        }

        [Fact]
        public void ARecord_Should_NotOpenWithTheMasterKeyOfAnotherVault()
        {
            // Arrange
            var data = RandomNumberGenerator.GetBytes(32);
            using var vault = SecretVault.Create();
            using var other = SecretVault.Create();
            using var secret = vault.Seal(data);
            using var moved = new SealedSecret(other, secret.Record, secret.Length);

            // Act, Assert
            Assert.Throws<CryptographicException>(() => moved.Expose(0, static (bytes, _) => bytes.Length));
            Assert.True(secret.Expose(data, static (bytes, e) => bytes.SequenceEqual(e)));
        }

        [Fact]
        public void ASealedSecret_Should_BeAKeyForAPrimitive()
        {
            // Arrange
            var keyBytes = RandomNumberGenerator.GetBytes(32);
            var data = RandomNumberGenerator.GetBytes(200);
            var aes = new MicrosoftAesGcm(new DefaultRandom());
            using var vault = SecretVault.Create();
            using var sealedKey = vault.Seal(keyBytes);
            using var plainKey = new Secret(keyBytes);

            // Act
            var encrypted = aes.Encrypt(sealedKey, data);

            // Assert: the same key as an ordinary ISecret reads it, and the other way round
            Assert.Equal(data, aes.Decrypt(plainKey, encrypted));
            Assert.Equal(data, aes.Decrypt(sealedKey, aes.Encrypt(plainKey, data)));
        }

        // More secrets than any system locked in the measurements (44 on Windows, 16 with the usual limit on Linux),
        // and more than the 16 384 bytes of the master key: the vault still has one protected region.
        [Fact]
        public void AVault_Should_HoldManySecrets_WithOneProtectedRegion()
        {
            // Arrange
            const int Count = 20_000;

            using var vault = SecretVault.Create();
            using var pages = SecretPagesLedger.Start();
            var protection = vault.Protection;
            var secrets = new SealedSecret[Count];

            // Act
            for (var i = 0; i < Count; i++)
            {
                secrets[i] = vault.Seal(32, i, static (bytes, seed) => Fill(bytes, seed));
            }

            // Assert
            var expected = new byte[32];

            for (var i = 0; i < Count; i++)
            {
                Fill(expected, i);

                Assert.True(secrets[i].Expose(expected, static (bytes, e) => bytes.SequenceEqual(e)), $"secret {i} reads back wrong");
            }

            foreach (var secret in secrets)
            {
                secret.Dispose();
            }

            Assert.Equal(protection, vault.Protection);
            Assert.Empty(pages.Released); // no secret had pages of the system to give back
        }

        [Fact]
        public async Task ManyThreads_Should_ReadTheirOwnSecrets()
        {
            // Arrange
            using var vault = SecretVault.Create();
            var secrets = Enumerable.Range(0, 64).Select(i => vault.Seal(48, i, static (bytes, seed) => Fill(bytes, seed))).ToArray();
            var wrong = 0;

            // Act
            await Parallel.ForAsync(0, 6400, new ParallelOptions { MaxDegreeOfParallelism = 8 }, (n, _) =>
            {
                var i = n % secrets.Length;
                var expected = new byte[48];

                Fill(expected, i);

                if (!secrets[i].Expose(expected, static (bytes, e) => bytes.SequenceEqual(e)))
                {
                    Interlocked.Increment(ref wrong);
                }

                return ValueTask.CompletedTask;
            });

            // Assert
            Assert.Equal(0, wrong);
        }

        // A reader that races with Dispose gets the secret or ObjectDisposedException: never other bytes, and never
        // the error of a damaged record.
        [Theory]
        [InlineData(true)]
        [InlineData(false)]
        public async Task Dispose_DuringReads_Should_GiveTheSecretOrObjectDisposed(bool disposeTheVault)
        {
            var roundsWithARace = 0;

            for (var round = 0; round < 20; round++)
            {
                // Arrange
                var vault = SecretVault.Create();
                var secret = vault.Seal(48, 7, static (bytes, seed) => Fill(bytes, seed));
                var expected = new byte[48];
                var failures = new System.Collections.Concurrent.ConcurrentQueue<string>();
                var read = 0;
                var refused = 0;
                using var start = new ManualResetEventSlim();

                Fill(expected, 7);

                var readers = Enumerable.Range(0, 4).Select(_ => Task.Run(() =>
                {
                    start.Wait();

                    for (var i = 0; i < 2000; i++)
                    {
                        try
                        {
                            if (!secret.Expose(expected, static (bytes, e) => bytes.SequenceEqual(e)))
                            {
                                failures.Enqueue("a reader got other bytes");
                            }

                            Interlocked.Increment(ref read);
                        }
                        catch (ObjectDisposedException)
                        {
                            Interlocked.Increment(ref refused);

                            return;
                        }
                        catch (Exception e)
                        {
                            failures.Enqueue(e.GetType().Name + ": " + e.Message);

                            return;
                        }
                    }
                })).ToArray();

                // Act: Dispose comes when the readers are at work
                start.Set();
                SpinWait.SpinUntil(() => Volatile.Read(ref read) > 0, TimeSpan.FromSeconds(30));

                if (disposeTheVault)
                {
                    vault.Dispose();
                }
                else
                {
                    secret.Dispose();
                }

                await Task.WhenAll(readers).WaitAsync(TimeSpan.FromSeconds(60));

                // Assert
                Assert.Empty(failures);
                Assert.Throws<ObjectDisposedException>(() => secret.Expose(0, static (bytes, _) => bytes.Length));

                if (read > 0 && refused > 0)
                {
                    roundsWithARace++;
                }

                vault.Dispose();
                secret.Dispose();
            }

            // without a round in which Dispose met readers at work, the rounds above prove nothing
            Assert.True(roundsWithARace > 0, "in no round of 20 did Dispose come while readers were at work");
        }

        [Fact]
        public void ADisposedSecretOrVault_Should_RefuseEveryUse()
        {
            // Arrange
            var vault = SecretVault.Create();
            var secret = vault.SealRandom(32);
            var gone = vault.SealRandom(32);

            // Act
            gone.Dispose();
            gone.Dispose(); // a second call is no error

            // Assert: the disposed secret
            Assert.Null(gone.Record);
            Assert.Equal(32, gone.Length);
            Assert.Throws<ObjectDisposedException>(() => gone.Expose(0, static (bytes, _) => bytes.Length));
            Assert.Throws<ObjectDisposedException>(() => gone.Expose(0, static (ReadOnlySpan<byte> _, int _) => { }));
            Assert.Throws<ObjectDisposedException>(() => gone.WriteSecretIntoBuffer(new ArraySegment<byte>(new byte[32])));

            // the other secret of the vault still reads
            Assert.Equal(32, secret.Expose(0, static (bytes, _) => bytes.Length));

            // Act
            vault.Dispose();
            vault.Dispose();

            // Assert: the disposed vault
            var buffer = new byte[32];

            buffer.AsSpan().Fill(0xAA);

            // without a race the error names the vault, not the object inside it that holds the master key (a reader
            // that is past the check of the vault when Dispose comes gets the error of that object)
            Assert.EndsWith(nameof(SecretVault), Assert.Throws<ObjectDisposedException>(() => secret.Expose(0, static (bytes, _) => bytes.Length)).ObjectName);
            Assert.Throws<ObjectDisposedException>(() => secret.WriteSecretIntoBuffer(new ArraySegment<byte>(buffer)));
            Assert.All(buffer, b => Assert.Equal(0xAA, b));
            Assert.EndsWith(nameof(SecretVault), Assert.Throws<ObjectDisposedException>(() => vault.Seal(new byte[] { 1 })).ObjectName);
            Assert.Throws<ObjectDisposedException>(() => vault.SealRandom(32));

            var called = false;

            Assert.Throws<ObjectDisposedException>(() => vault.Seal(32, 0, (_, _) => called = true));
            Assert.False(called, "the delegate wrote a secret for a vault that is disposed");
        }

        [Fact]
        public void TheVault_Should_RefuseWrongArguments()
        {
            using var vault = SecretVault.Create();
            using var secret = vault.SealRandom(32);

            Assert.Throws<ArgumentException>(() => vault.Seal(ReadOnlySpan<byte>.Empty));
            Assert.Throws<ArgumentOutOfRangeException>(() => vault.Seal(0, 0, static (_, _) => { }));
            Assert.Throws<ArgumentOutOfRangeException>(() => vault.Seal(-1, 0, static (_, _) => { }));
            Assert.Throws<ArgumentOutOfRangeException>(() => vault.SealRandom(0));
            Assert.Throws<ArgumentNullException>(() => vault.Seal<int>(32, 0, null));

            // a length that no record can have is refused before a buffer of that length exists
            Assert.Equal(Array.MaxLength - 48, SecretVault.MaxSecretLength);
            Assert.Throws<ArgumentOutOfRangeException>(() => vault.Seal(SecretVault.MaxSecretLength + 1, 0, static (_, _) => { }));
            Assert.Throws<ArgumentOutOfRangeException>(() => vault.SealRandom(int.MaxValue));

            Assert.Throws<ArgumentNullException>(() => secret.Expose<int, int>(0, null));
            Assert.Throws<ArgumentNullException>(() => secret.Expose<int>(0, null));
            // the parameter name shows that the class refused the buffer, not the cipher behind it
            Assert.Equal("buffer", Assert.Throws<ArgumentException>(() => secret.WriteSecretIntoBuffer(new ArraySegment<byte>(new byte[31]))).ParamName);
            Assert.Equal("buffer", Assert.Throws<ArgumentException>(() => secret.WriteSecretIntoBuffer(new ArraySegment<byte>(new byte[33]))).ParamName);
            Assert.Equal("buffer", Assert.Throws<ArgumentException>(() => secret.WriteSecretIntoBuffer(default)).ParamName);
        }

        // The master key is one ProtectedSecret of 16 384 bytes, and the options of the caller are its options.
        [Fact]
        public void TheMasterKey_Should_BeOneProtectedSecret_WithTheOptionsOfTheCaller()
        {
            // Arrange
            using var pages = SecretPagesLedger.Start();

            // Act
            var vault = SecretVault.Create();
            var readable = SecretVault.CreateWith(new ProtectedSecretOptions { NoAccessAtRest = false });
            var inAnArray = SecretVault.CreateWith(new ProtectedSecretOptions { WithoutSystemPages = true });
            var onPages = vault.Protection.HasFlag(SecretProtection.SystemPages);

            // Assert
            using (var atRest = ProtectedSecret.CreateRandom(32))
            using (var open = ProtectedSecret.CreateRandom(32, new ProtectedSecretOptions { NoAccessAtRest = false }))
            {
                // the lock depends on how much the process has locked already, so it is left out of the comparison
                Assert.Equal(atRest.Protection & ~SecretProtection.LockedInMemory, vault.Protection & ~SecretProtection.LockedInMemory);
                Assert.Equal(open.Protection & ~SecretProtection.LockedInMemory, readable.Protection & ~SecretProtection.LockedInMemory);
            }

            Assert.False(readable.Protection.HasFlag(SecretProtection.NoAccessAtRest));
            Assert.Equal(SecretProtection.None, inAnArray.Protection);
            Assert.Throws<InvalidOperationException>(() => SecretVault.CreateWith(new ProtectedSecretOptions { WithoutSystemPages = true, Required = SecretProtection.SystemPages }));

            // each of the three reads its secrets
            foreach (var each in new[] { vault, readable, inAnArray })
            {
                using var secret = each.Seal("a secret"u8);

                Assert.True(secret.Expose(0, static (bytes, _) => bytes.SequenceEqual("a secret"u8)));
            }

            var before = pages.Released.Count;

            vault.Dispose();

            // the master key was one region of 16 384 bytes, and it went back with zeros
            if (onPages)
            {
                var released = Assert.Single(pages.Released.Skip(before));

                Assert.Equal(SecretVault.MasterKeySizeInBytes, released.Length);
                Assert.True(released.Zeros, "the master key was not wiped before its pages went back");
            }

            readable.Dispose();
            inAnArray.Dispose();
        }

        private static void Fill(Span<byte> bytes, int seed)
        {
            // other constants than the dump tests have: a pattern of this class must never be one that they search for
            var x = ((ulong)seed * 0xD6E8FEB86659FD93UL) + 0x5851F42D4C957F2DUL;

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
