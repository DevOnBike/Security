using System.Security.Cryptography;
using DevOnBike.Heimdall.Cryptography.Abstractions;
using DevOnBike.Heimdall.PostQuantumCryptography;
using DevOnBike.Heimdall.PostQuantumCryptography.Abstractions;
using DevOnBike.Heimdall.Primitives;
using Microsoft.AspNetCore.DataProtection;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Pkcs;

namespace DevOnBike.Security.Tests.Pqc
{
    /// <summary>
    /// <c>ISigner.CreateSignature(data, ISecret)</c>: the private key comes from a secret, for example from a vault. The
    /// wipe of the key buffer of each signer is in <c>SecretWipeTests</c>.
    /// </summary>
    public sealed class SigningWithSecretTests
    {
        private static readonly byte[] Data = "a message"u8.ToArray();

        public static TheoryData<string> Signers() => new(SignerRow.Names);

        // RFC 8032, section 7.1, TEST 2: Ed25519 is deterministic, so the signature is a known answer.
        [Fact]
        public void Ed25519_Should_GiveTheKnownAnswer_WithASealedKey()
        {
            // Arrange
            var seed = Convert.FromHexString("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb");
            var der = PrivateKeyInfoFactory.CreatePrivateKeyInfo(new Ed25519PrivateKeyParameters(seed)).GetDerEncoded();
            using var vault = SecretVault.Create();
            using var key = vault.Seal(der);

            // Act
            var signature = new Ed25519Signer().CreateSignature([0x72], key);

            // Assert
            Assert.Equal(
                "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
                Convert.ToHexStringLower(signature));
        }

        [Theory]
        [MemberData(nameof(Signers))]
        public void ASignature_WithASecret_Should_VerifyWithThePublicKey(string name)
        {
            // Arrange
            var row = SignerRow.Create(name);
            using var vault = SecretVault.Create();
            using var sealedKey = vault.Seal(row.PrivateKey);
            using var plainKey = new Secret(row.PrivateKey);

            // Act: on the class and through the interface, with a sealed secret and with another ISecret
            var signatures = new[]
            {
                row.OfTheClass(Data, sealedKey),
                row.Signer.CreateSignature(Data, sealedKey),
                row.Signer.CreateSignature(Data, plainKey)
            };

            // Assert
            Assert.All(signatures, signature => Assert.True(row.Signer.VerifySignature(Data, signature, row.PublicKey)));
            Assert.All(signatures, signature => Assert.False(row.Signer.VerifySignature("another message"u8.ToArray(), signature, row.PublicKey)));
        }

        // A method that the interface supplies is not visible on a variable of a class type: each signer declares it. And
        // a signer whose private key changes with each signature must not have it.
        [Fact]
        public void EachSignerOfTheLibrary_Should_DeclareTheOverload_AndAStatefulOneMustNot()
        {
            var types = typeof(ISigner).Assembly.GetTypes();
            var signers = types.Where(type => type.IsClass && !type.IsAbstract && type.IsAssignableTo(typeof(ISigner))).ToArray();
            var stateful = types.Where(type => type.IsAssignableTo(typeof(IStatefulSigner))).ToArray();

            Assert.Equal(SignerRow.All.Count, signers.Length); // a new signer needs a row, and with it its two rows in SecretWipeTests
            Assert.All(signers, type => Assert.NotNull(type.GetMethod(nameof(ISigner.CreateSignature), [typeof(byte[]), typeof(ISecret)])));

            Assert.Equal(2, stateful.Length); // the interface and HssSigner
            Assert.All(stateful, type => Assert.DoesNotContain(
                type.GetMethods().SelectMany(method => method.GetParameters()),
                parameter => parameter.ParameterType.IsAssignableTo(typeof(ISecret))));
        }

        [RequiresPlatformFact(PlatformFeature.MlDsa)]
        public void TheRowForMlDsaOfThePlatform_Should_RunOnThisMachine() => Assert.Contains("ml-dsa-platform", SignerRow.Names);

        [RequiresPlatformFact(PlatformFeature.SlhDsa)]
        public void TheRowForSlhDsaOfThePlatform_Should_RunOnThisMachine() => Assert.Contains("slh-dsa-platform", SignerRow.Names);

        [Fact]
        public void ASignerWithTheEarlierOverloadsOnly_Should_GetTheKeyOfTheSecret_InABufferThatIsWiped()
        {
            // Arrange
            var keyBytes = RandomNumberGenerator.GetBytes(85);
            using var vault = SecretVault.Create();
            using var key = vault.Seal(keyBytes);
            var signer = new RecordingSigner();

            // Act
            var signature = ((ISigner)signer).CreateSignature(Data, key);

            // Assert
            Assert.Equal([1, 2, 3], signature);
            Assert.Same(Data, signer.Data);
            Assert.Equal(keyBytes, signer.KeyDuringTheCall);
            Assert.True(signer.KeyNeverMoves, "the private key was in an ordinary array");
            Assert.All(signer.KeyArray, b => Assert.Equal(0, b));
        }

        [Fact]
        public void AFailureOfTheSigner_Should_ReachTheCaller_AndTheKeyIsWiped()
        {
            // Arrange
            using var key = new Secret(RandomNumberGenerator.GetBytes(85));
            var failure = new InvalidOperationException("the signer failed");
            var signer = new RecordingSigner { FailWith = failure };

            // Act
            var thrown = Assert.Throws<InvalidOperationException>(() => ((ISigner)signer).CreateSignature(Data, key));

            // Assert
            Assert.Same(failure, thrown);
            Assert.Contains(signer.KeyDuringTheCall, b => b != 0);
            Assert.All(signer.KeyArray, b => Assert.Equal(0, b));
        }

        [Theory]
        [MemberData(nameof(Signers))]
        public void MissingArguments_Should_BeRefused(string name)
        {
            // Arrange
            var row = SignerRow.Create(name);
            using var key = new Secret(row.PrivateKey);

            // Act, Assert: data that is null is not an empty message
            Assert.Equal("data", Assert.Throws<ArgumentNullException>(() => row.OfTheClass(null, key)).ParamName);
            Assert.Equal("privateKey", Assert.Throws<ArgumentNullException>(() => row.OfTheClass(Data, null)).ParamName);
            Assert.Equal("data", Assert.Throws<ArgumentNullException>(() => row.Signer.CreateSignature(null, key)).ParamName);
            Assert.Equal("privateKey", Assert.Throws<ArgumentNullException>(() => row.Signer.CreateSignature(Data, (ISecret)null)).ParamName);
        }

        // The signers of the library have a method of their own, so only such a signer runs the body of the interface.
        [Fact]
        public void MissingArguments_Should_BeRefused_ByTheBodyOfTheInterface()
        {
            // Arrange
            using var key = new Secret(RandomNumberGenerator.GetBytes(85));
            var signer = new RecordingSigner();

            // Act, Assert
            Assert.Equal("data", Assert.Throws<ArgumentNullException>(() => ((ISigner)signer).CreateSignature(null, key)).ParamName);
            Assert.Equal("privateKey", Assert.Throws<ArgumentNullException>(() => ((ISigner)signer).CreateSignature(Data, (ISecret)null)).ParamName);
            Assert.Null(signer.KeyArray);
        }

        [Fact]
        public void ADamagedSealedKey_Should_BeACryptographicException_BeforeTheSignerRuns()
        {
            // Arrange
            using var vault = SecretVault.Create();
            using var key = vault.SealRandom(85);
            var signer = new RecordingSigner();

            key.Record[^1] ^= 1;

            // Act, Assert
            Assert.ThrowsAny<CryptographicException>(() => ((ISigner)signer).CreateSignature(Data, key));
            Assert.Null(signer.KeyArray);
        }

        [Fact]
        public void ADisposedKeyOrVault_Should_BeRefused_BeforeTheSignerRuns()
        {
            // Arrange
            var vault = SecretVault.Create();
            var disposed = vault.SealRandom(85);
            var orphan = vault.SealRandom(85);
            var signer = new RecordingSigner();

            disposed.Dispose();

            // Act, Assert
            Assert.Throws<ObjectDisposedException>(() => ((ISigner)signer).CreateSignature(Data, disposed));

            vault.Dispose();

            Assert.Throws<ObjectDisposedException>(() => ((ISigner)signer).CreateSignature(Data, orphan));
            Assert.Null(signer.KeyArray);
        }
    }
}
