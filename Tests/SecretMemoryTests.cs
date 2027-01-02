using System.Security.Cryptography;
using DevOnBike.Heimdall;
using DevOnBike.Heimdall.Cryptography;
using DevOnBike.Heimdall.Cryptography.Abstractions;
using DevOnBike.Heimdall.Cryptography.Contracts;
using DevOnBike.Heimdall.Exceptions;
using DevOnBike.Heimdall.PostQuantumCryptography;
using DevOnBike.Heimdall.PostQuantumCryptography.Abstractions;
using DevOnBike.Heimdall.PostQuantumCryptography.Contracts;
using DevOnBike.Heimdall.Primitives;
using DevOnBike.Heimdall.Randomization;
using Microsoft.AspNetCore.DataProtection;

namespace DevOnBike.Security.Tests
{
    /// <summary>
    /// Key material must be in a buffer that the garbage collector never moves: a buffer that moved leaves its earlier
    /// bytes behind, and the wipe then removes one copy of two. These tests ask the runtime where each key buffer of the
    /// library is. They use no call of an operating system, so they are the same test on Windows, Linux and macOS.
    /// </summary>
    public sealed class SecretMemoryTests
    {
        /// <summary>
        /// True when the array is on the Pinned Object Heap (or, for 85 000 bytes and more, on the Large Object Heap,
        /// which is not compacted by default). The runtime reports both as the oldest generation from the first moment;
        /// a small ordinary array starts in generation 0. Ask directly after the allocation.
        /// </summary>
        private static bool NeverMoves(byte[] array) => GC.GetGeneration(array) == GC.MaxGeneration;

        public static TheoryData<string> KeyDerivationFunctions() => new() { "hkdf-microsoft", "hkdf-bouncycastle", "sp800-108" };

        private static IKeyDerivationFunction Resolve(string name) => name switch
        {
            "hkdf-microsoft" => new MicrosoftHkdfKeyDerivationFunction(),
            "hkdf-bouncycastle" => new BouncyCastleHkdfKeyDerivationFunction(),
            _ => new Sp800108HmacCounterKeyDerivationFunction()
        };

        // Control of the check itself: it must tell the two kinds of array apart, or every test below proves nothing.
        [Fact]
        public void TheCheck_Should_TellAnOrdinaryArrayFromOneThatNeverMoves()
        {
            Assert.False(NeverMoves(new byte[32]));
            Assert.True(NeverMoves(GC.AllocateArray<byte>(32, pinned: true)));

            using var safe = SafeByteArray.Create(32);

            Assert.True(NeverMoves(safe));
        }

        // The platform's own functions, called directly: a reference that does not pass through the classes under test.
        private static byte[] Reference(string name, byte[] ikm, int length, byte[] label, byte[] context) => name == "sp800-108"
            ? SP800108HmacCounterKdf.DeriveBytes(ikm, HashAlgorithmName.SHA256, label, context, length)
            : HKDF.DeriveKey(HashAlgorithmName.SHA256, ikm, length, salt: label, info: context);

        [Theory]
        [MemberData(nameof(KeyDerivationFunctions))]
        public void DeriveKey_IntoADestination_Should_GiveTheKeyOfTheOtherOverload(string name)
        {
            var kdf = Resolve(name);
            var ikm = RandomNumberGenerator.GetBytes(32);
            var label = RandomNumberGenerator.GetBytes(16);
            var context = RandomNumberGenerator.GetBytes(24);

            // 8160 bytes is the most that HKDF-SHA256 gives (255 blocks)
            foreach (var length in new[] { 1, 16, 32, 33, 64, 100, 8160 })
            {
                var expected = Reference(name, ikm, length, label, context);
                var destination = new byte[length + 2];

                Assert.Equal(expected, kdf.DeriveKey(ikm, length, label, context));

                destination[0] = 0xAA;
                destination[^1] = 0xBB;

                kdf.DeriveKey(ikm, destination.AsSpan(1, length), label, context);

                Assert.Equal(expected, destination[1..^1]);
                Assert.Equal(0xAA, destination[0]);     // nothing is written outside the destination
                Assert.Equal(0xBB, destination[^1]);
            }

            // no label and no context, which the streaming classes and older callers use
            var bare = new byte[32];

            kdf.DeriveKey(ikm, bare, [], []);

            Assert.Equal(Reference(name, ikm, 32, [], []), bare);
            Assert.Equal(bare, kdf.DeriveKey(ikm, 32, [], []));
        }

        // One byte above the most that HKDF-SHA256 gives: both overloads of an implementation refuse it in the same way.
        [Theory]
        [InlineData("hkdf-microsoft")]
        [InlineData("hkdf-bouncycastle")]
        public void DeriveKey_Should_RefuseMoreThanHkdfGives_InBothOverloads(string name)
        {
            var kdf = Resolve(name);
            var fromArrayOverload = Assert.ThrowsAny<Exception>(() => kdf.DeriveKey(new byte[32], 8161, [], []));
            var destination = new byte[8161];

            Assert.Throws(fromArrayOverload.GetType(), () => kdf.DeriveKey(new byte[32], destination, [], []));
        }

        [Theory]
        [MemberData(nameof(KeyDerivationFunctions))]
        public void DeriveKey_IntoADestination_Should_RefuseAnEmptyDestination(string name)
        {
            Assert.Throws<ArgumentException>(() => Resolve(name).DeriveKey(new byte[32], Span<byte>.Empty, [], []));
        }

        // RFC 5869, Appendix A, Test Case 1 (HKDF-SHA256), through the new overload.
        [Theory]
        [InlineData("hkdf-microsoft")]
        [InlineData("hkdf-bouncycastle")]
        public void DeriveKey_IntoADestination_Should_MatchRfc5869TestCase1(string name)
        {
            var ikm = Convert.FromHexString("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b");
            var salt = Convert.FromHexString("000102030405060708090a0b0c");
            var info = Convert.FromHexString("f0f1f2f3f4f5f6f7f8f9");
            var expected = Convert.FromHexString(
                "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865");

            var okm = new byte[42];

            Resolve(name).DeriveKey(ikm, okm, salt, info);

            Assert.Equal(expected, okm);
        }

        // An implementation of the interface that was written before the new overload existed still works: the interface
        // supplies the overload, with the same key, and wipes the array that the old overload returned.
        [Fact]
        public void DeriveKey_IntoADestination_Should_WorkForAnImplementationThatHasOnlyTheArrayOverload()
        {
            var old = new ArrayOnlyKdf();
            IKeyDerivationFunction kdf = old;
            var ikm = RandomNumberGenerator.GetBytes(32);
            var destination = new byte[48];

            kdf.DeriveKey(ikm, destination, "label"u8, "context"u8);

            Assert.Equal(new MicrosoftHkdfKeyDerivationFunction().DeriveKey(ikm, 48, "label"u8, "context"u8), destination);
            Assert.NotNull(old.LastReturned);
            Assert.All(old.LastReturned, b => Assert.Equal(0, b));
        }

        // A key of another length than the request must not be used: a key of 16 bytes for a request of 32 would be copied
        // into the start of the buffer and leave 16 zeros behind it.
        [Theory]
        [InlineData(16)]
        [InlineData(31)]
        [InlineData(33)]
        [InlineData(64)]
        public void DeriveKey_IntoADestination_Should_RefuseAKeyOfAnotherLength_FromAnImplementationOfACaller(int returned)
        {
            var wrong = new ArrayOnlyKdf(returned);
            IKeyDerivationFunction kdf = wrong;
            var destination = new byte[32];

            Assert.Throws<UnusableKeyException>(() => kdf.DeriveKey(new byte[32], destination, "label"u8, "context"u8));
            Assert.All(destination, b => Assert.Equal(0, b));
            Assert.All(wrong.LastReturned, b => Assert.Equal(0, b));

            using var key = new Secret(RandomNumberGenerator.GetBytes(AbstractStreamingAesGcm.KeySizeInBytes));
            using var output = new MemoryStream();

            Assert.Throws<UnusableKeyException>(() => new MicrosoftStreamingAesGcm(wrong).Encrypt(key, new MemoryStream(new byte[10]), output));
        }

        // The streaming classes derive their sub-key through the new overload. With a key derivation function of a caller
        // that has only the old overload, they must still write the same format.
        [Fact]
        public void StreamingAead_Should_WriteTheSameFormat_WithAKeyDerivationFunctionThatHasOnlyTheArrayOverload()
        {
            var keyBytes = RandomNumberGenerator.GetBytes(AbstractStreamingAesGcm.KeySizeInBytes);
            var plaintext = RandomNumberGenerator.GetBytes(100_000);

            using var key = new Secret(keyBytes);
            using var sealedStream = new MemoryStream();

            new MicrosoftStreamingAesGcm(new ArrayOnlyKdf()).Encrypt(key, new MemoryStream(plaintext), sealedStream);

            foreach (var reader in new IStreamingAead[] { new MicrosoftStreamingAesGcm(), new BouncyCastleStreamingAesGcm(), new BouncyCastleStreamingAesGcm(new ArrayOnlyKdf()) })
            {
                using var opened = new MemoryStream();

                reader.Decrypt(key, new MemoryStream(sealedStream.ToArray()), opened);

                Assert.Equal(plaintext, opened.ToArray());
            }
        }

        // A span does not tell where its memory is. What a test can see is the overload that the streaming classes call:
        // the one with a destination, so the sub-key never exists in an array that the key derivation function made.
        [Fact]
        public void StreamingAead_Should_DeriveItsSubKey_IntoADestination()
        {
            using var key = new Secret(RandomNumberGenerator.GetBytes(AbstractStreamingAesGcm.KeySizeInBytes));

            foreach (var create in new Func<IKeyDerivationFunction, IStreamingAead>[] { kdf => new MicrosoftStreamingAesGcm(kdf), kdf => new BouncyCastleStreamingAesGcm(kdf) })
            {
                var kdf = new RecordingKdf();
                var aead = create(kdf);

                using var sealedStream = new MemoryStream();

                aead.Encrypt(key, new MemoryStream(new byte[100]), sealedStream);
                aead.Decrypt(key, new MemoryStream(sealedStream.ToArray()), new MemoryStream());

                Assert.Equal(2, kdf.IntoADestination);
                Assert.Equal(0, kdf.AsANewArray);
            }
        }

        [Fact]
        public void GetBytes_Should_ReturnTheSecret_InAnArrayThatNeverMoves()
        {
            var value = RandomNumberGenerator.GetBytes(48);

            using var secret = new Secret(value);

            var bytes = secret.GetBytes();

            Assert.True(NeverMoves(bytes));
            Assert.Equal(value, bytes);
        }

        // The rows for an algorithm of the platform exist only where the platform has it. Where it does not, the two
        // tests at the end of this class are reported as skipped; no row returns early and reports "passed".
        private static TheoryData<string> WithPlatformRows(params string[] always)
        {
            var rows = new TheoryData<string>();

            foreach (var name in always)
            {
                rows.Add(name);
            }

            if (PlatformSupport.Has(PlatformFeature.MlKem))
            {
                rows.Add("ml-kem-platform");
            }

            if (PlatformSupport.Has(PlatformFeature.CompositeMlKem))
            {
                rows.Add("composite-ml-kem");
            }

            return rows;
        }

        public static TheoryData<string> KeyPairGenerators() => WithPlatformRows("ecdh", "ed25519", "x25519", "ml-kem", "ml-dsa", "slh-dsa", "hss");

        [Theory]
        [MemberData(nameof(KeyPairGenerators))]
        public void GeneratedPrivateKey_Should_BeInAnArrayThatNeverMoves_AndBeWipedByDispose(string name)
        {
#pragma warning disable SYSLIB5006 // ML-KEM of the platform is experimental on net10.0
            IAsymmetricKeyPairGenerator generator = name switch
            {
#if NET11_0_OR_GREATER
                "composite-ml-kem" => new CompositeMlKemKeysGenerator(),
#endif
                "ecdh" => new EcdhKeysGenerator(),
                "ed25519" => new Ed25519KeysGenerator(),
                "x25519" => new X25519KeysGenerator(),
                "ml-kem" => new MlKemKeysGenerator(),
                "ml-dsa" => new MlDsaKeysGenerator(),
                "slh-dsa" => new SlhDsaKeysGenerator(),
                "hss" => new HssKeysGenerator(),
                _ => new MicrosoftMlKemKeysGenerator()
            };
#pragma warning restore SYSLIB5006

            var pair = generator.GenerateKeyPair();
            var content = pair.Private.Content;

            Assert.True(NeverMoves(content), "the private key is in an ordinary array");
            Assert.NotEmpty(content);
            Assert.Contains(content, b => b != 0);

            pair.Private.Dispose();

            Assert.All(content, b => Assert.Equal(0, b));
        }

        // ---------------------------------------------------------------- secrets that pass between classes as byte[]

        public static TheoryData<string> Kems() => WithPlatformRows("ml-kem");

        [Theory]
        [MemberData(nameof(Kems))]
        public void Kem_Should_GiveItsSharedSecret_InAnArrayThatNeverMoves(string name)
        {
#pragma warning disable SYSLIB5006 // ML-KEM of the platform is experimental on net10.0
            (IEncapsulation kem, IAsymmetricKeyPairGenerator generator) = name switch
            {
#if NET11_0_OR_GREATER
                "composite-ml-kem" => (new CompositeMlKemEncapsulation(), new CompositeMlKemKeysGenerator()),
#endif
                "ml-kem-platform" => (new MicrosoftMlKemEncapsulation(), new MicrosoftMlKemKeysGenerator()),
                _ => ((IEncapsulation)new MlKemEncapsulation(), (IAsymmetricKeyPairGenerator)new MlKemKeysGenerator())
            };
#pragma warning restore SYSLIB5006

            var pair = generator.GenerateKeyPair();
            var sent = kem.Encapsulate(pair.Public);
            var received = kem.Decapsulate(pair.Private, sent.Encapsulation);

            Assert.True(NeverMoves(sent.SharedSecret), "the secret of the sender is in an ordinary array");
            Assert.True(NeverMoves(received), "the secret of the recipient is in an ordinary array");
            Assert.Equal(sent.SharedSecret, received);
            Assert.Contains(received, b => b != 0);
        }

        [Theory]
        [InlineData("ecdh")]
        [InlineData("x25519")]
        public void KeyAgreement_Should_GiveItsSharedSecret_InAnArrayThatNeverMoves(string name)
        {
            var pair = name == "ecdh" ? new EcdhKeysGenerator().GenerateKeyPair() : new X25519KeysGenerator().GenerateKeyPair();

            var (sent, ephemeral) = HybridKeyAgreement.Agree(pair.Public.Content, RecommendedSecureRandom.Instance);
            var received = HybridKeyAgreement.Agree(pair.Private.Content, ephemeral);

            Assert.True(NeverMoves(sent), "the secret of the sender is in an ordinary array");
            Assert.True(NeverMoves(received), "the secret of the recipient is in an ordinary array");
            Assert.Equal(32, sent.Length);      // P-256 and X25519: a secret of fixed width
            Assert.Equal(sent, received);
            Assert.Contains(received, b => b != 0);
        }

        public static TheoryData<string> KeyWrappers() => new()
        {
            "bouncycastle",
#if NET11_0_OR_GREATER
            "platform",
#endif
        };

        [Theory]
        [MemberData(nameof(KeyWrappers))]
        public void KeyWrap_Should_GiveTheUnwrappedKey_InAnArrayThatNeverMoves(string name)
        {
#if NET11_0_OR_GREATER
            IKeyWrapper wrapper = name == "platform" ? new MicrosoftAesKeyWrap() : new BouncyCastleAesKeyWrap();
#else
            Assert.Equal("bouncycastle", name);

            IKeyWrapper wrapper = new BouncyCastleAesKeyWrap();
#endif
            var kek = RandomNumberGenerator.GetBytes(32);

            // 20 bytes: a length that the wrap pads
            foreach (var length in new[] { 16, 20, 32, 64 })
            {
                var key = RandomNumberGenerator.GetBytes(length);
                var before = key.ToArray();

                var unwrapped = wrapper.Unwrap(kek, wrapper.Wrap(kek, key));

                Assert.True(NeverMoves(unwrapped), "the unwrapped key is in an ordinary array");
                Assert.Equal(before, unwrapped);
                Assert.Equal(before, key);      // the key of the caller is not changed
            }
        }

        [Fact]
        public void HChaCha20_Should_GiveItsSubKey_InAnArrayThatNeverMoves()
        {
            var key = RandomNumberGenerator.GetBytes(32);
            var nonce = RandomNumberGenerator.GetBytes(16);

            var subKey = HChaCha20.DeriveSubKey(key, nonce);
            var expected = new byte[32];

            HChaCha20.DeriveSubKey(key, nonce, expected);

            Assert.True(NeverMoves(subKey));
            Assert.Equal(expected, subKey);
            Assert.True(NeverMoves(HChaCha20.CreateSubKeyBuffer()));
        }

#if NET11_0_OR_GREATER
#pragma warning disable SYSLIB5009 // HPKE of the platform is experimental
        [RequiresPlatformFact(PlatformFeature.Hpke)]
        public void Hpke_Should_GiveTheDecapsulationKey_InAnArrayThatNeverMoves()
        {
            var hpke = new MicrosoftHpke(PlatformSupport.HpkeSuite());
            var (encapsulationKey, decapsulationKey) = hpke.GenerateKeyPair();
            var plaintext = "sealed"u8.ToArray();

            Assert.True(NeverMoves(decapsulationKey), "the private key is in an ordinary array");

            // the array is a working key
            var (encapsulatedSecret, ciphertext) = hpke.Seal(encapsulationKey, plaintext);

            Assert.Equal(plaintext, hpke.Open(decapsulationKey, encapsulatedSecret, ciphertext));
        }
#pragma warning restore SYSLIB5009
#endif

        // A protected member for classes of a caller; the classes of the library do not call it.
        [Fact]
        public void CreateKeyBuffer_Should_GiveAnArrayThatNeverMoves()
        {
            Assert.True(NeverMoves(new ChaChaProbe().KeyBuffer()));
            Assert.True(NeverMoves(new XChaChaProbe().KeyBuffer()));
            Assert.Equal(32, new ChaChaProbe().KeyBuffer().Length);
            Assert.Equal(32, new XChaChaProbe().KeyBuffer().Length);
        }

        private sealed class ChaChaProbe() : MicrosoftChaCha20Poly1305(new DefaultRandom())
        {
            public byte[] KeyBuffer() => CreateKeyBuffer();
        }

        private sealed class XChaChaProbe() : MicrosoftXChaCha20Poly1305(new DefaultRandom())
        {
            public byte[] KeyBuffer() => CreateKeyBuffer();
        }

        // The state that the caller must store after each signature: it is a private key.
        [Fact]
        public void HssSigner_Should_GiveTheUpdatedPrivateKey_InAnArrayThatNeverMoves()
        {
            var pair = new HssKeysGenerator().GenerateKeyPair();
            var signer = new HssSigner();
            var data = "a message"u8.ToArray();

            var first = signer.CreateSignature(data, pair.Private.Content);

            Assert.True(NeverMoves(first.UpdatedPrivateKey), "the updated private key is in an ordinary array");

            // the array is a working key: the next signature comes from it and verifies
            var second = signer.CreateSignature(data, first.UpdatedPrivateKey);

            Assert.True(NeverMoves(second.UpdatedPrivateKey));
            Assert.Equal(first.RemainingSignatures - 1, second.RemainingSignatures);
            Assert.True(signer.VerifySignature(data, second.Signature, pair.Public.Content));
            Assert.NotEqual(first.Signature, second.Signature);
        }

        [RequiresPlatformFact(PlatformFeature.MlKem)]
        public void TheRowsForMlKemOfThePlatform_Should_RunOnThisMachine()
        {
            Assert.True(HasRow(Kems(), "ml-kem-platform"));
            Assert.True(HasRow(KeyPairGenerators(), "ml-kem-platform"));
        }

        [RequiresPlatformFact(PlatformFeature.CompositeMlKem)]
        public void TheRowsForCompositeMlKem_Should_RunOnThisMachine()
        {
            Assert.True(HasRow(Kems(), "composite-ml-kem"));
            Assert.True(HasRow(KeyPairGenerators(), "composite-ml-kem"));
        }

        private static bool HasRow(TheoryData<string> rows, string name) => ((IEnumerable<object[]>)rows).Any(row => Equals(row[0], name));

        // A null is a defect of the caller of the helper; it must not become an empty key.
        [Fact]
        public void SecretBytes_Own_Should_RefuseNull_AndCopy_Should_LeaveItsSourceAsItIs()
        {
            Assert.Throws<ArgumentNullException>(() => SecretBytes.Own(null));

            var source = RandomNumberGenerator.GetBytes(40);
            var before = source.ToArray();
            var copy = SecretBytes.Copy(source);

            Assert.True(NeverMoves(copy));
            Assert.Equal(before, copy);
            Assert.Equal(before, source);

            var owned = SecretBytes.Own(source);

            Assert.True(NeverMoves(owned));
            Assert.Equal(before, owned);
            Assert.All(source, b => Assert.Equal(0, b));
            Assert.Empty(SecretBytes.Allocate(0));

            // the source is wiped also when the copy cannot be made: here the allocation of this flow fails
            var left = RandomNumberGenerator.GetBytes(16);

            using (var ledger = SecretBufferLedger.Start())
            {
                ledger.FailTheNextAllocationWith = new InvalidOperationException("no copy");

                Assert.Throws<InvalidOperationException>(() => SecretBytes.Own(left));
            }

            Assert.All(left, b => Assert.Equal(0, b));
        }

        // The documented contract of the factory for an encoding that the caller made: the array is kept, not copied.
        [Fact]
        public void PrivateKey_FromAnArrayOfTheCaller_Should_KeepThatArray()
        {
            var encoded = RandomNumberGenerator.GetBytes(64);

            using var key = AsymmetricPrivateKey.Create("any", encoded);

            Assert.Same(encoded, key.Content);
        }

        // The key that wraps the data key, and the data key: both are in arrays that never move, and both are wiped when
        // the call ends. The envelope is still read by a service without the subclass.
        [Fact]
        public void EnvelopedService_Should_KeepItsKeys_InArraysThatNeverMove_AndWipeThem()
        {
            var classical = new EcdhKeysGenerator().GenerateKeyPair();
            var kem = new MlKemKeysGenerator().GenerateKeyPair();
            // with a key derivation function that returns ordinary arrays: the service must not pass such an array on
            var watching = new WatchingService(classical, kem, new ArrayOnlyKdf());
            var plaintext = RandomNumberGenerator.GetBytes(1000);

            var envelope = watching.Encrypt(plaintext, "aad"u8.ToArray());

            Assert.Equal(3, watching.Keys.Count);   // the combined secret, the key encryption key, the data encryption key

            // the array in which the random source gave the data key: its bytes were moved, and it was wiped
            Assert.All(Assert.Single(watching.RandomForTheDataKey), b => Assert.Equal(0, b));
            Assert.All(watching.Keys, key => Assert.True(key.NeverMoved, key.Name + " was in an ordinary array"));
            Assert.All(watching.Keys, key => Assert.All(key.Bytes, b => Assert.Equal(0, b)));

            watching.Keys.Clear();

            Assert.Equal(plaintext, watching.Decrypt(envelope));
            Assert.Equal(2, watching.Keys.Count);   // decryption: the combined secret and the key encryption key
            Assert.All(watching.Keys, key => Assert.True(key.NeverMoved, key.Name + " was in an ordinary array"));
            Assert.All(watching.Keys, key => Assert.All(key.Bytes, b => Assert.Equal(0, b)));

            var plain = new PqcEnvelopedCryptoService(classical, kem, new MicrosoftHkdfKeyDerivationFunction(), new MlKemEncapsulation(), new DefaultRandom());

            Assert.Equal(plaintext, plain.Decrypt(envelope));
        }

        // The data key of a subclass can be a key of AES-128 or AES-192: the length rule of Decrypt must let it pass.
        [Theory]
        [InlineData(16)]
        [InlineData(24)]
        [InlineData(32)]
        public void EnvelopedService_Should_ReadAnEnvelope_WhoseDataKeyHasAnotherKeyLengthOfAes(int keyLength)
        {
            var service = new WatchingService(new EcdhKeysGenerator().GenerateKeyPair(), new MlKemKeysGenerator().GenerateKeyPair(), new MicrosoftHkdfKeyDerivationFunction(), keyLength);
            var plaintext = RandomNumberGenerator.GetBytes(100);

            var envelope = service.Encrypt(plaintext, []);

            Assert.Equal(keyLength, envelope.WrappedDek.Length);
            Assert.Equal(plaintext, service.Decrypt(envelope));
        }

        // The length of the wrapped key comes from the envelope. A forged envelope must not make the service allocate a
        // key buffer of that length (two of them, with the second attempt for an earlier envelope).
        [Fact]
        public void EnvelopedService_Should_RefuseAWrappedKeyOfAnotherLength_BeforeItAllocatesForIt()
        {
            const int forged = 8 * 1024 * 1024;

            var service = new WatchingService(new EcdhKeysGenerator().GenerateKeyPair(), new MlKemKeysGenerator().GenerateKeyPair(), new MicrosoftHkdfKeyDerivationFunction());
            var envelope = service.Encrypt(RandomNumberGenerator.GetBytes(100), []);

            service.Decrypt(envelope);              // everything that is made once (curves, tables) exists now
            service.Keys.Clear();

            var large = WithWrappedKey(envelope, new byte[forged]);
            var before = GC.GetAllocatedBytesForCurrentThread();

            Assert.Throws<AuthenticationTagMismatchException>(() => service.Decrypt(large));

            var allocated = GC.GetAllocatedBytesForCurrentThread() - before;

            Assert.True(allocated < forged / 8, $"decryption allocated {allocated} bytes for a forged length of {forged}");
            Assert.Single(service.Keys, key => key.Name == "the key encryption key");
            Assert.DoesNotContain(service.Keys, key => key.Name == "the earlier key encryption key");  // no second key agreement

            foreach (var length in new[] { 0, 1, 15, 17, 23, 25, 31, 33, 48, 64 })
            {
                var other = WithWrappedKey(envelope, new byte[length]);

                service.Keys.Clear();

                Assert.Throws<AuthenticationTagMismatchException>(() => service.Decrypt(other));

                // refused by the length rule: a length that reached the decryption would start the second attempt
                Assert.DoesNotContain(service.Keys, key => key.Name == "the earlier key encryption key");
            }
        }

        private static PqcEnvelopedEncryptedData WithWrappedKey(PqcEnvelopedEncryptedData source, byte[] wrappedKey) => new()
        {
            Encrypted = source.Encrypted,
            DataNonce = source.DataNonce,
            DataTag = source.DataTag,
            Encapsulation = source.Encapsulation,
            ClassicalEncapsulation = source.ClassicalEncapsulation,
            KekNonce = source.KekNonce,
            KekTag = source.KekTag,
            WrappedDek = wrappedKey,
            Aad = source.Aad
        };

        // The data key exists before the key that wraps it. When that second step fails, the data key is still wiped.
        [Fact]
        public void EnvelopedService_Should_WipeTheDataKey_WhenTheKeyAgreementFails()
        {
            var service = new WatchingService(new EcdhKeysGenerator().GenerateKeyPair(), new MlKemKeysGenerator().GenerateKeyPair(), new MicrosoftHkdfKeyDerivationFunction())
            {
                FailKeyAgreement = true
            };

            Assert.Throws<InvalidOperationException>(() => service.Encrypt(new byte[10], []));

            var dataKey = Assert.Single(service.Keys);

            Assert.Equal("the data encryption key", dataKey.Name);
            Assert.All(dataKey.Bytes, b => Assert.Equal(0, b));
        }

        /// <summary>
        /// HKDF-SHA256 as an implementation of the interface looked before 11.3.0: the array overload only. With
        /// <paramref name="returned"/> it returns a key of that length whatever the request is, which is a defect.
        /// </summary>
        private sealed class ArrayOnlyKdf(int? returned = null) : IKeyDerivationFunction
        {
            public byte[] LastReturned { get; private set; }

            public byte[] DeriveKey(ReadOnlySpan<byte> ikm, int outputLength, ReadOnlySpan<byte> label, ReadOnlySpan<byte> context)
            {
                LastReturned = new byte[returned ?? outputLength];

                HKDF.DeriveKey(HashAlgorithmName.SHA256, ikm, LastReturned, salt: label, info: context);

                return LastReturned;
            }
        }

        private sealed class RecordingKdf : IKeyDerivationFunction
        {
            private readonly MicrosoftHkdfKeyDerivationFunction _inner = new();

            public int AsANewArray { get; private set; }

            public int IntoADestination { get; private set; }

            public byte[] DeriveKey(ReadOnlySpan<byte> ikm, int outputLength, ReadOnlySpan<byte> label, ReadOnlySpan<byte> context)
            {
                AsANewArray++;

                return _inner.DeriveKey(ikm, outputLength, label, context);
            }

            public void DeriveKey(ReadOnlySpan<byte> ikm, Span<byte> destination, ReadOnlySpan<byte> label, ReadOnlySpan<byte> context)
            {
                IntoADestination++;

                _inner.DeriveKey(ikm, destination, label, context);
            }
        }

        private sealed class WatchingService(IAsymmetricKeyPair classical, IAsymmetricKeyPair kem, IKeyDerivationFunction kdf, int dataKeyLength = 32)
            : PqcEnvelopedCryptoService(classical, kem, kdf, new MlKemEncapsulation(), new DefaultRandom())
        {
            public List<(string Name, byte[] Bytes, bool NeverMoved)> Keys { get; } = [];

            public bool FailKeyAgreement { get; init; }

            protected override (byte[] wrappingKey, byte[] pqcEncapsulation, byte[] classicalEncapsulation) CreateKeyWrappingKeyForEncryption()
            {
                return FailKeyAgreement ? throw new InvalidOperationException("the key agreement failed") : base.CreateKeyWrappingKeyForEncryption();
            }

            public List<byte[]> RandomForTheDataKey { get; } = [];

            protected override byte[] GenerateRandomBytes(int size)
            {
                var random = base.GenerateRandomBytes(size == 32 ? dataKeyLength : size);

                if (size == 32)
                {
                    RandomForTheDataKey.Add(random);
                }

                return random;
            }

            protected override byte[] DeriveKey(byte[] data, byte[] context)
            {
                Keys.Add(("the combined secret", data, NeverMoves(data)));

                var key = base.DeriveKey(data, context);

                Keys.Add(("the key encryption key", key, NeverMoves(key)));

                return key;
            }

#pragma warning disable CS0672, CS0618 // the overload that only reads envelopes written before 11.2.0
            protected override byte[] DeriveKey(byte[] data)
            {
                var key = base.DeriveKey(data);

                Keys.Add(("the earlier key encryption key", key, NeverMoves(key)));

                return key;
            }
#pragma warning restore CS0672, CS0618

            protected override byte[] GenerateDataEncryptionKey()
            {
                var key = base.GenerateDataEncryptionKey();

                Keys.Add(("the data encryption key", key, NeverMoves(key)));

                return key;
            }
        }
    }
}
