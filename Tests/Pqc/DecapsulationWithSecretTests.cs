using System.Security.Cryptography;
using DevOnBike.Heimdall.PostQuantumCryptography.Abstractions;
using DevOnBike.Heimdall.Primitives;
using DevOnBike.Security.Tests.PdfSigning;
using Microsoft.AspNetCore.DataProtection;

namespace DevOnBike.Security.Tests.Pqc
{
    /// <summary>
    /// <c>IKeyDecapsulator.Decapsulate(ISecret, encapsulation)</c>: the private key comes from a secret, for example from a
    /// vault. The wipe of the key buffer of each KEM is in <c>SecretWipeTests</c>.
    /// </summary>
    public sealed class DecapsulationWithSecretTests
    {
        private static readonly byte[] Encapsulation = [9, 8, 7];

        public static TheoryData<string> Kems() => new(KemRow.Names);

        [Theory]
        [MemberData(nameof(Kems))]
        public void ASecret_Should_GiveTheSharedSecretOfTheSender(string name)
        {
            // Arrange
            var row = KemRow.Create(name);
            var sent = row.Kem.Encapsulate(row.Keys.Public);
            using var vault = SecretVault.Create();
            using var sealedKey = vault.Seal(row.Keys.Private.Content);
            using var plainKey = new Secret(row.Keys.Private.Content);

            // Act: on the class and through the interface, with a sealed secret and with another ISecret
            var received = new[]
            {
                row.OfTheClass(sealedKey, sent.Encapsulation),
                row.Kem.Decapsulate(sealedKey, sent.Encapsulation),
                row.Kem.Decapsulate(plainKey, sent.Encapsulation)
            };

            // Assert
            Assert.All(received, secret => Assert.Equal(sent.SharedSecret, secret));
            Assert.Equal(sent.SharedSecret, row.Kem.Decapsulate(row.Keys.Private, sent.Encapsulation)); // the key object of the caller is not wiped
        }

        // A method that the interface supplies is not visible on a variable of a class type: each KEM has it itself.
        [Fact]
        public void EachKemOfTheLibrary_Should_HaveTheOverload()
        {
            var kems = typeof(IKeyDecapsulator).Assembly.GetTypes()
                .Where(type => type.IsClass && !type.IsAbstract && type.IsAssignableTo(typeof(IKeyDecapsulator))).ToArray();

            Assert.Equal(KemRow.All.Count, kems.Length); // a new KEM needs a row here, and its rows in SecretWipeTests
            Assert.All(kems, type => Assert.NotNull(type.GetMethod(nameof(IKeyDecapsulator.Decapsulate), [typeof(ISecret), typeof(byte[])])));
        }

        [RequiresPlatformFact(PlatformFeature.MlKem)]
        public void TheRowForMlKemOfThePlatform_Should_RunOnThisMachine() => Assert.Contains("ml-kem-platform", KemRow.Names);

        [Fact]
        public void ADecapsulatorWithTheEarlierOverloadOnly_Should_GetTheKeyOfTheSecret_InABufferThatIsWiped()
        {
            // Arrange
            var keyBytes = RandomNumberGenerator.GetBytes(85);
            var key = new RecordingSecret(keyBytes);
            var decapsulator = new RecordingDecapsulator();

            // Act
            var secret = ((IKeyDecapsulator)decapsulator).Decapsulate(key, Encapsulation);

            // Assert
            Assert.Equal([1, 2, 3], secret);
            Assert.Same(Encapsulation, decapsulator.Encapsulation);
            Assert.Equal(keyBytes, decapsulator.KeyDuringTheCall);
            Assert.Equal(string.Empty, decapsulator.AlgorithmName);
            Assert.True(decapsulator.KeyNeverMoves, "the private key was in an ordinary array");
            Assert.All(decapsulator.KeyArray, b => Assert.Equal(0, b));
            Assert.Equal(1, key.Reads);
        }

        [Fact]
        public void AFailureOfTheKem_Should_ReachTheCaller_AndTheKeyIsWiped()
        {
            // Arrange
            using var key = new Secret(RandomNumberGenerator.GetBytes(85));
            var failure = new InvalidOperationException("the KEM failed");
            var decapsulator = new RecordingDecapsulator { FailWith = failure };

            // Act
            var thrown = Assert.Throws<InvalidOperationException>(() => ((IKeyDecapsulator)decapsulator).Decapsulate(key, Encapsulation));

            // Assert
            Assert.Same(failure, thrown);
            Assert.Contains(decapsulator.KeyDuringTheCall, b => b != 0);
            Assert.All(decapsulator.KeyArray, b => Assert.Equal(0, b));
        }

        [Theory]
        [MemberData(nameof(Kems))]
        public void MissingArguments_Should_BeRefused_BeforeTheSecretIsRead(string name)
        {
            // Arrange
            var row = KemRow.Create(name);
            var key = new RecordingSecret(row.Keys.Private.Content);

            // Act, Assert
            Assert.Equal("encapsulation", Assert.Throws<ArgumentNullException>(() => row.OfTheClass(key, null)).ParamName);
            Assert.Equal("encapsulation", Assert.Throws<ArgumentNullException>(() => row.Kem.Decapsulate(key, null)).ParamName);
            Assert.Equal("privateKey", Assert.Throws<ArgumentNullException>(() => row.OfTheClass(null, Encapsulation)).ParamName);
            Assert.Equal("privateKey", Assert.Throws<ArgumentNullException>(() => row.Kem.Decapsulate((ISecret)null, Encapsulation)).ParamName);
            Assert.Equal(0, key.Reads);
        }

        // The KEM classes of the library have a method of their own, so only such a decapsulator runs the body of the interface.
        [Fact]
        public void MissingArguments_Should_BeRefused_ByTheBodyOfTheInterface()
        {
            // Arrange
            var key = new RecordingSecret(RandomNumberGenerator.GetBytes(85));
            var decapsulator = new RecordingDecapsulator();

            // Act, Assert
            Assert.Equal("encapsulation", Assert.Throws<ArgumentNullException>(() => ((IKeyDecapsulator)decapsulator).Decapsulate(key, null)).ParamName);
            Assert.Equal("privateKey", Assert.Throws<ArgumentNullException>(() => ((IKeyDecapsulator)decapsulator).Decapsulate((ISecret)null, Encapsulation)).ParamName);
            Assert.Equal(0, key.Reads);
            Assert.Null(decapsulator.KeyArray);
        }

        [Fact]
        public void ASecretThatDoesNotOpen_Should_KeepItsException_AndTheKemDoesNotRun()
        {
            // Arrange
            var vault = SecretVault.Create();
            var damaged = vault.SealRandom(85);
            var disposed = vault.SealRandom(85);
            var orphan = vault.SealRandom(85);
            var decapsulator = new RecordingDecapsulator();

            damaged.Record[^1] ^= 1;
            disposed.Dispose();

            // Act, Assert
            Assert.ThrowsAny<CryptographicException>(() => ((IKeyDecapsulator)decapsulator).Decapsulate(damaged, Encapsulation));
            Assert.Throws<ObjectDisposedException>(() => ((IKeyDecapsulator)decapsulator).Decapsulate(disposed, Encapsulation));

            vault.Dispose();

            Assert.Throws<ObjectDisposedException>(() => ((IKeyDecapsulator)decapsulator).Decapsulate(orphan, Encapsulation));
            Assert.Null(decapsulator.KeyArray);
        }

        // A secret of the caller can write a part of the key and then fail. The ledger sees the buffer of the library.
        [Fact]
        public void ASecretThatFailsAfterItWrote_Should_LeaveNoKeyInTheBuffer()
        {
            // Arrange
            using var ledger = SecretBufferLedger.Start();

            // Act
            Assert.Throws<TimeoutException>(() => ((IKeyDecapsulator)new RecordingDecapsulator()).Decapsulate(new SecretThatFailsAfterItWrote(85), Encapsulation));

            // Assert
            var buffer = Assert.Single(ledger.Buffers);

            Assert.Equal(85, buffer.Length);
            Assert.All(buffer, b => Assert.Equal(0, b));
        }
    }
}
