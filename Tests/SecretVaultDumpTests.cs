using DevOnBike.Heimdall;
using DevOnBike.Heimdall.Primitives;

namespace DevOnBike.Security.Tests
{
    /// <summary>
    /// The claim of <see cref="SecretVault"/>, asked of another process that writes a full dump of this one: between
    /// two uses the dump holds the encrypted records, and it holds neither a sealed secret nor the master key.
    /// </summary>
    [Collection(TimingSensitiveCollection.Name)]
    public sealed class SecretVaultDumpTests
    {
        [RequiresSystemFact(SystemFeature.FullDump)]
        public void AFullDump_Should_HoldTheRecords_AndNeitherASealedSecretNorTheMasterKey()
        {
            // Arrange: each pattern is computed in its final place, so the process holds it once
            var control = GC.AllocateArray<byte>(48, pinned: true);

            Fill(control, 1);

            using var masterKey = ProtectedSecret.Create(SecretVault.MasterKeySizeInBytes, 2UL, static (bytes, seed) => Fill(bytes, seed));
            using var vault = new SecretVault(masterKey);
            var secrets = new SealedSecret[100];

            for (var i = 0; i < secrets.Length; i++)
            {
                using var plain = SafeByteArray.Create(48);

                Fill(plain.Span, (ulong)(100 + i));

                secrets[i] = vault.Seal(plain.ReadOnlySpan);
            }

            // a use before the dump: the buffers of a use are wiped, and the pages of the master key are closed again. The
            // expected bytes are not made here: that array would be in the dump
            using (var open = secrets[0].Open())
            {
                Assert.Equal(48, open.Length);
            }

            Assert.True(vault.Protection.HasFlag(SecretProtection.NoAccessAtRest), "this system gave no pages without access, so the dump holds the master key: " + vault.Protection);

            var path = ProcessDump.NewFile();

            try
            {
                // Act
                ProcessDump.WriteFull(path);

                // the ciphertext of one record, copied only now: before the dump the record is its one copy
                var record = secrets[99].Record.AsSpan(48).ToArray();
                // three windows of the master key: its start (Pattern(2)), its middle and its end
                var whole = new byte[SecretVault.MasterKeySizeInBytes];

                Fill(whole, 2);

                var found = ProcessDump.Contains(path, Pattern(1), Pattern(2), Pattern(3), Pattern(100), Pattern(199), record, whole[8000..8048], whole[^48..]);

                // Assert: the search finds memory of the process, and finds nothing that was never there
                Assert.True(found[0], "the dump does not hold the control in a pinned array: the search proves nothing");
                Assert.False(found[2], "the dump holds a pattern that the process never had: the search proves nothing");
                Assert.True(found[5], "the dump does not hold an encrypted record, which is on the ordinary heap");
                Assert.False(found[1], "the dump holds the start of the master key of the vault");
                Assert.False(found[6], "the dump holds the middle of the master key of the vault");
                Assert.False(found[7], "the dump holds the end of the master key of the vault");
                Assert.False(found[3], "the dump holds the first sealed secret, which was also used before the dump");
                Assert.False(found[4], "the dump holds the last sealed secret");
            }
            finally
            {
                File.Delete(path);
            }

            Assert.True(secrets[99].Holds(Pattern(199)));
            GC.KeepAlive(control);
        }

        private static byte[] Pattern(ulong seed)
        {
            var pattern = new byte[48];

            Fill(pattern, seed);

            return pattern;
        }

        // The first 48 bytes do not depend on the length, so Pattern(2) is the start of the master key. The constants are
        // of this class only: the other test classes leave their patterns on the heap of the same process.
        private static void Fill(Span<byte> bytes, ulong seed)
        {
            var x = (seed * 0xA24BAED4963EE407UL) + 0x9FB21C651E98DF25UL;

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
