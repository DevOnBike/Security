using DevOnBike.Heimdall.Exceptions;
using DevOnBike.Heimdall.Primitives;

namespace DevOnBike.Security.Tests
{
    /// <summary>
    /// What <see cref="SecretVaultOptions.Required"/> makes of a vault. The promise of the simple form is that a vault
    /// of <see cref="SecretVault.Create"/> keeps its master key out of a dump between two uses; a system that cannot do
    /// that gets an exception and not a weaker vault.
    /// </summary>
    public sealed class SecretVaultOptionsTests
    {
        private const SecretProtection OutOfADump = SecretProtection.SystemPages | SecretProtection.NoAccessAtRest;

        private static bool ThePlatformHasPages => Environment.Is64BitProcess
            && (OperatingSystem.IsWindows() || OperatingSystem.IsLinux() || OperatingSystem.IsMacOS());

        [Fact]
        public void Create_Should_GiveAMasterKeyThatIsOutOfADump_OrRefuse()
        {
            Assert.Equal(OutOfADump, new SecretVaultOptions().Required);

            if (!ThePlatformHasPages)
            {
                Assert.Throws<InvalidOperationException>(() => SecretVault.Create());

                return;
            }

            using var vault = SecretVault.Create();
            using var same = SecretVault.Create(new SecretVaultOptions());

            Assert.True(vault.Protection.HasFlag(OutOfADump), vault.Protection.ToString());
            Assert.True(same.Protection.HasFlag(OutOfADump), same.Protection.ToString());
        }

        [Fact]
        public void Create_Should_RefuseASystemWithoutPages_AndNameWhatIsMissing()
        {
            // Act
            var refused = Assert.Throws<SecretProtectionException>(() => SecretVault.Create(new SecretVaultOptions { WithoutSystemPages = true }));

            // Assert
            Assert.Contains("SystemPages, NoAccessAtRest", refused.Message, StringComparison.Ordinal);
            Assert.DoesNotContain("LockedInMemory", refused.Message, StringComparison.Ordinal);
        }

        [Fact]
        public void RequiredNone_Should_AcceptASystemWithoutPages_AndReportIt()
        {
            // Arrange
            using var vault = SecretVault.Create(new SecretVaultOptions { Required = SecretProtection.None, WithoutSystemPages = true });

            // Act
            using var secret = vault.Seal("a secret"u8);
            using var open = secret.Open();

            // Assert
            Assert.Equal(SecretProtection.None, vault.Protection);
            Assert.True(open.Span.SequenceEqual("a secret"u8));
        }

        // Where the system has pages, a caller who requires nothing gets the same form of them as the default.
        [Fact]
        public void RequiredNone_Should_NotMakeTheVaultWeaker_WhereTheSystemHasPages()
        {
            if (!ThePlatformHasPages)
            {
                Assert.Equal(SecretProtection.None, SecretVault.Create(new SecretVaultOptions { Required = SecretProtection.None }).Protection);

                return;
            }

            using var vault = SecretVault.Create(new SecretVaultOptions { Required = SecretProtection.None });

            Assert.True(vault.Protection.HasFlag(OutOfADump), vault.Protection.ToString());
        }

        // The pages stay readable in one case only: the caller names the lock, does not name "no access at rest", and
        // the system does not give both.
        [Theory]
        [InlineData(SecretProtection.None, false, true)]
        [InlineData(SecretProtection.None, true, true)]
        [InlineData(OutOfADump, false, true)]
        [InlineData(OutOfADump, true, true)]
        [InlineData(SecretProtection.LockedInMemory, false, false)]
        [InlineData(SecretProtection.LockedInMemory, true, true)]
        [InlineData(SecretProtection.LockedInMemory | SecretProtection.SystemPages | SecretProtection.GuardPages, false, false)]
        [InlineData(SecretProtection.LockedInMemory | SecretProtection.NoAccessAtRest, false, true)]
        [InlineData(SecretProtection.LockedInMemory | SecretProtection.NoAccessAtRest, true, true)]
        public void TheRequiredProtections_Should_ChooseTheFormOfThePages(SecretProtection required, bool aClosedPageKeepsItsLock, bool noAccessAtRest)
        {
            var options = new SecretVaultOptions { Required = required }.ForTheMasterKey(aClosedPageKeepsItsLock);

            Assert.Equal(noAccessAtRest, options.NoAccessAtRest);
            Assert.Equal(required, options.Required);
            Assert.False(options.WithoutSystemPages);
        }

        // The system can refuse a lock because other tests of this process use its limit at that moment. So a refusal is
        // not a failure by itself: it is one when the pages alone, in the form that the vault must choose, get a lock.
        [Fact]
        public void ARequiredLock_Should_BeGiven_WhereTheSystemGivesOneToTheSamePages()
        {
            const int Attempts = 50;

            var options = new SecretVaultOptions { Required = SecretProtection.LockedInMemory };
            var theSystemLocks = false;

            for (var attempt = 0; attempt < Attempts; attempt++)
            {
                try
                {
                    using var vault = SecretVault.Create(options);
                    using var secret = vault.Seal("a secret"u8);
                    using var open = secret.Open();

                    Assert.True(open.Span.SequenceEqual("a secret"u8));
                    Assert.True(vault.Protection.HasFlag(SecretProtection.LockedInMemory), vault.Protection.ToString());
                    Assert.Equal(SecretPages.KeepsItsLockWithoutAccess, vault.Protection.HasFlag(SecretProtection.NoAccessAtRest));

                    return;
                }
                catch (InvalidOperationException refused)
                {
                    Assert.EndsWith("require: LockedInMemory.", refused.Message, StringComparison.Ordinal);
                }

                using var pages = ProtectedSecret.CreateRandom(SecretVault.MasterKeySizeInBytes, new ProtectedSecretOptions { NoAccessAtRest = SecretPages.KeepsItsLockWithoutAccess });

                theSystemLocks |= pages.Protection.HasFlag(SecretProtection.LockedInMemory);
            }

            Assert.False(theSystemLocks, "the system locks 16 KB for this process, and no vault got a lock");
        }

        // The mark exists on Linux only, where the kernel has it since version 3.4.
        [Fact]
        public void TheMarkOfACoreDump_Should_BeRefused_WhereTheSystemDoesNotHaveIt()
        {
            var options = new SecretVaultOptions { Required = OutOfADump | SecretProtection.ExcludedFromCoreDump };

            if (OperatingSystem.IsLinux() && ThePlatformHasPages)
            {
                using var vault = SecretVault.Create(options);

                Assert.True(vault.Protection.HasFlag(SecretProtection.ExcludedFromCoreDump), vault.Protection.ToString());

                return;
            }

            Assert.Contains("ExcludedFromCoreDump", Assert.Throws<SecretProtectionException>(() => SecretVault.Create(options)).Message, StringComparison.Ordinal);
        }

        [Fact]
        public void ALockAndNoAccessAtRest_Should_BeRefused_WhereTheSystemDoesNotGiveBoth()
        {
            if (OperatingSystem.IsLinux())
            {
                // Linux gives both while its limit allows it: ARequiredLock_Should_BeGiven_WhereTheSystemGivesOneToTheSamePages
                Assert.True(SecretPages.KeepsItsLockWithoutAccess);

                return;
            }

            Assert.Throws<SecretProtectionException>(() =>
                SecretVault.Create(new SecretVaultOptions { Required = SecretProtection.NoAccessAtRest | SecretProtection.LockedInMemory }));
        }
    }
}
