using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using DevOnBike.Heimdall.Cryptography;
using DevOnBike.Heimdall.Cryptography.Abstractions;
using DevOnBike.Heimdall.FormatPreservingEncryption;
using DevOnBike.Heimdall.Hashing;
using DevOnBike.Heimdall.PdfSigning;
using DevOnBike.Heimdall.PdfSigning.Abstractions;
using DevOnBike.Heimdall.PostQuantumCryptography;
using DevOnBike.Heimdall.PostQuantumCryptography.Abstractions;
using DevOnBike.Heimdall.PostQuantumCryptography.Contracts;
using DevOnBike.Heimdall.Primitives;
using DevOnBike.Heimdall.Randomization;
using DevOnBike.Security.Tests.Certificates;
using DevOnBike.Security.Tests.PdfSigning;
using DevOnBike.Security.Tests.Pqc;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.Extensions.Options;

namespace DevOnBike.Security.Tests
{
    /// <summary>
    /// After an operation, each secret buffer that the library allocated for it holds zeros, also when the operation
    /// failed. The only exceptions are the arrays that the operation gives to its caller. The library reports every
    /// buffer at its allocation (<see cref="SecretBytes.Observer"/>), so these tests also see the buffers that never
    /// leave one method: a key copy, the bytes of a password, a key that a failed step leaves behind.
    ///
    /// <para>What these tests cannot see: a secret that the library puts in an ordinary array (the compiler rule
    /// HMD006 looks for that); a buffer on the stack (the sub-key of <c>MicrosoftXChaCha20Poly1305</c> and the state
    /// of <c>HChaCha20</c>); the copies that Bouncy Castle and the platform make inside their own objects; and a wipe
    /// on a failure that comes before the first byte is written, because that buffer holds zeros without it.</para>
    /// </summary>
    public sealed class SecretWipeTests
    {
        private static readonly byte[] Data = RandomNumberGenerator.GetBytes(300);
        private static readonly byte[] Label = "label"u8.ToArray();

        private static readonly Lazy<Dictionary<string, SecretWipeCase>> All = new(() => Cases().ToDictionary(x => x.Name));

        public static TheoryData<string> Operations()
        {
            var rows = new TheoryData<string>();

            foreach (var name in All.Value.Keys)
            {
                rows.Add(name);
            }

            return rows;
        }

        [Theory]
        [MemberData(nameof(Operations))]
        public void Operation_Should_LeaveZerosInEachSecretBuffer_ThatItDoesNotGiveToItsCaller(string name)
        {
            // Arrange
            var operation = All.Value[name];
            var run = operation.Prepare();
            byte[][] given = [];
            Exception failure = null;

            // Act
            using var ledger = SecretBufferLedger.Start();

            try
            {
                given = run();
            }
            catch (Exception e)
            {
                failure = e;
            }

            var buffers = ledger.Buffers;
            var notWiped = ledger.NotWiped(given);

            // Assert
            Assert.True(operation.Fails == (failure != null), operation.Fails ? "the operation did not fail" : "the operation failed: " + failure);

            // a row without a buffer proves nothing: the operation no longer allocates through the helpers
            Assert.NotEmpty(buffers);
            Assert.True(notWiped.Count == 0, $"{notWiped.Count} of {buffers.Count} secret buffers were not wiped; lengths: {string.Join(", ", notWiped.Select(x => x.Length))}");

            // what the caller gets is one of the buffers (so it never moves), and it holds the secret
            Assert.All(given, array => Assert.Contains(buffers, buffer => ReferenceEquals(buffer, array)));
            Assert.All(given, array => Assert.Contains(array, b => b != 0));
        }

        // Control: the check must report a buffer that nobody wiped, and must not report one that was wiped.
        [Fact]
        public void TheCheck_Should_ReportABufferThatWasNotWiped()
        {
            using var ledger = SecretBufferLedger.Start();

            var left = SafeByteArray.Create(32);

            left.Span.Fill(7);

            using (var wiped = SafeByteArray.Create(32))
            {
                wiped.Span.Fill(7);
            }

            var copy = SecretBytes.Copy(Data);
            var owned = SecretBytes.Own(Data.ToArray());

            Assert.Equal(4, ledger.Buffers.Count);
            Assert.Equal(3, ledger.NotWiped().Count);
            Assert.Equal(2, ledger.NotWiped(copy).Count);

            // one byte is enough, also the last one
            var lastByte = SecretBytes.Allocate(64);

            lastByte[^1] = 1;

            Assert.Contains(ledger.NotWiped(copy, owned, (byte[])left), buffer => ReferenceEquals(buffer, lastByte));
        }

        // Tests run at the same time: a ledger must hold the buffers of its own flow, and no others.
        [Fact]
        public async Task ALedger_Should_HoldTheBuffersOfItsOwnFlowOnly()
        {
            byte[] fromAnotherFlow = null;
            byte[] afterTheEnd;
            IReadOnlyList<byte[]> seen;

            using (var ledger = SecretBufferLedger.Start())
            {
                var here = SecretBytes.Allocate(8);
                var inATask = await Task.Run(() => SecretBytes.Allocate(8));

                using (ExecutionContext.SuppressFlow())
                {
                    var thread = new Thread(() => fromAnotherFlow = SecretBytes.Allocate(8));

                    thread.Start();
                    thread.Join();
                }

                seen = ledger.Buffers;

                Assert.Equal(2, seen.Count);
                Assert.Same(here, seen[0]);
                Assert.Same(inATask, seen[1]);
            }

            afterTheEnd = SecretBytes.Allocate(8);

            Assert.NotNull(fromAnotherFlow);
            Assert.DoesNotContain(seen, buffer => ReferenceEquals(buffer, fromAnotherFlow) || ReferenceEquals(buffer, afterTheEnd));
        }

        // ---------------------------------------------------------------- the operations

        private static ISecret Key(int size) => new Secret(RandomNumberGenerator.GetBytes(size));

        private static Func<byte[][]> Do(Action action) => () =>
        {
            action();

            return [];
        };

        private static byte[] Changed(byte[] source)
        {
            var copy = source.ToArray();

            copy[^1] ^= 1;

            return copy;
        }

        private static IEnumerable<SecretWipeCase> Cases()
        {
            var random = new DefaultRandom();

            // ---- AEAD: the key of the caller is filled into a buffer for the time of one call
            var aesGcmMicrosoft = new MicrosoftAesGcm(random);
            var aesGcmBouncyCastle = new BouncyCastleAesGcm(random);
            var chaChaMicrosoft = new MicrosoftChaCha20Poly1305(random);
            var chaChaBouncyCastle = new BouncyCastleChaCha20Poly1305(random);
            var xChaChaMicrosoft = new MicrosoftXChaCha20Poly1305(random);
            var xChaChaBouncyCastle = new BouncyCastleXChaCha20Poly1305(random);
            var aesGcmSiv = new BouncyCastleAesGcmSiv(random);
            var ascon = new BouncyCastleAsconAead128(random);

            var aeads = new (string Name, int KeySize, Func<ISecret, byte[], byte[]> Encrypt, Func<ISecret, byte[], byte[]> Decrypt)[]
            {
                ("aes-gcm (platform)", 32, aesGcmMicrosoft.Encrypt, aesGcmMicrosoft.Decrypt),
                ("aes-gcm (bouncy castle)", 32, aesGcmBouncyCastle.Encrypt, aesGcmBouncyCastle.Decrypt),
                ("chacha20-poly1305 (platform)", 32, chaChaMicrosoft.Encrypt, chaChaMicrosoft.Decrypt),
                ("chacha20-poly1305 (bouncy castle)", 32, chaChaBouncyCastle.Encrypt, chaChaBouncyCastle.Decrypt),
                ("xchacha20-poly1305 (platform)", 32, xChaChaMicrosoft.Encrypt, xChaChaMicrosoft.Decrypt),
                ("xchacha20-poly1305 (bouncy castle)", 32, xChaChaBouncyCastle.Encrypt, xChaChaBouncyCastle.Decrypt),
                ("aes-gcm-siv", 32, aesGcmSiv.Encrypt, aesGcmSiv.Decrypt),
                ("ascon-aead128", 16, ascon.Encrypt, ascon.Decrypt),
            };

            foreach (var aead in aeads)
            {
                yield return new(aead.Name + ": encrypt", false, () =>
                {
                    var key = Key(aead.KeySize);

                    return Do(() => aead.Encrypt(key, Data));
                });

                yield return new(aead.Name + ": decrypt", false, () =>
                {
                    var key = Key(aead.KeySize);
                    var message = aead.Encrypt(key, Data);

                    return Do(() => aead.Decrypt(key, message));
                });

                yield return new(aead.Name + ": decrypt of a changed message", true, () =>
                {
                    var key = Key(aead.KeySize);
                    var message = Changed(aead.Encrypt(key, Data));

                    return Do(() => aead.Decrypt(key, message));
                });
            }

            // ---- streaming AEAD: the key of the caller and the sub-key of the stream
            var streams = new (string Name, IStreamingAead Aead)[]
            {
                ("streaming aes-gcm (platform)", new MicrosoftStreamingAesGcm()),
                ("streaming aes-gcm (bouncy castle)", new BouncyCastleStreamingAesGcm()),
            };

            foreach (var stream in streams)
            {
                byte[] Seal(ISecret key)
                {
                    using var output = new MemoryStream();

                    stream.Aead.Encrypt(key, new MemoryStream(Data), output);

                    return output.ToArray();
                }

                yield return new(stream.Name + ": encrypt", false, () =>
                {
                    var key = Key(32);

                    return Do(() => stream.Aead.Encrypt(key, new MemoryStream(Data), new MemoryStream()));
                });

                yield return new(stream.Name + ": decrypt", false, () =>
                {
                    var key = Key(32);
                    var message = Seal(key);

                    return Do(() => stream.Aead.Decrypt(key, new MemoryStream(message), new MemoryStream()));
                });

                yield return new(stream.Name + ": decrypt of a changed stream", true, () =>
                {
                    var key = Key(32);
                    var message = Changed(Seal(key));

                    return Do(() => stream.Aead.Decrypt(key, new MemoryStream(message), new MemoryStream()));
                });
            }

            // the key of the caller is in its buffer already, and the sub-key holds a part of a key
            yield return new("streaming aes-gcm (platform): encrypt, and the key derivation fails after it wrote", true, () =>
            {
                var key = Key(32);
                var aead = new MicrosoftStreamingAesGcm(new KdfThatFailsAfterItWrote());

                return Do(() => aead.Encrypt(key, new MemoryStream(Data), new MemoryStream()));
            });

            // ---- AES key wrap: the copy of the key to wrap, and the unwrapped key that the caller gets
            var bouncyCastleWrap = new BouncyCastleAesKeyWrap();

            yield return new("aes-kw (bouncy castle): wrap", false, () =>
            {
                var kek = RandomNumberGenerator.GetBytes(32);
                var key = RandomNumberGenerator.GetBytes(32);

                return Do(() => bouncyCastleWrap.Wrap(kek, key));
            });

            var wrappers = new List<(string Name, IKeyWrapper Wrapper)> { ("aes-kw (bouncy castle)", bouncyCastleWrap) };

#if NET11_0_OR_GREATER
            wrappers.Add(("aes-kw (platform)", new MicrosoftAesKeyWrap()));
#endif

            foreach (var (wrapName, wrapper) in wrappers)
            {
                yield return new(wrapName + ": unwrap", false, () =>
                {
                    var kek = RandomNumberGenerator.GetBytes(32);
                    var wrapped = wrapper.Wrap(kek, RandomNumberGenerator.GetBytes(32));

                    return () => [wrapper.Unwrap(kek, wrapped)];
                });
            }

            // ---- HKDF of Bouncy Castle: the copy of the input key material
            var hkdf = new BouncyCastleHkdfKeyDerivationFunction();

            yield return new("hkdf (bouncy castle): derive", false, () =>
            {
                var ikm = RandomNumberGenerator.GetBytes(32);

                return Do(() => hkdf.DeriveKey(ikm, 32, Label, Label));
            });

            yield return new("hkdf (bouncy castle): derive into a destination", false, () =>
            {
                var ikm = RandomNumberGenerator.GetBytes(32);
                var destination = new byte[32];

                return Do(() => hkdf.DeriveKey(ikm, destination.AsSpan(), Label, Label));
            });

            yield return new("hkdf (bouncy castle): derive more than HKDF gives", true, () =>
            {
                var ikm = RandomNumberGenerator.GetBytes(32);

                return Do(() => hkdf.DeriveKey(ikm, 8161, Label, Label));
            });

            // ---- format-preserving encryption: the key and the tweak
            yield return new("ff1 credit card: encrypt", false, () =>
            {
                var fpe = new CreditCardFpe(Key(32), Key(8));

                return Do(() => fpe.Encrypt("4111111111111111"));
            });

            yield return new("ff1 credit card: decrypt", false, () =>
            {
                var fpe = new CreditCardFpe(Key(32), Key(8));
                var encrypted = fpe.Encrypt("4111111111111111");

                return Do(() => fpe.Decrypt(encrypted));
            });

            yield return new("ff1 credit card: a text below the smallest domain", true, () =>
            {
                var fpe = new CreditCardFpe(Key(32), Key(8));

                return Do(() => fpe.Encrypt("12345"));
            });

            yield return new("ff1 e-mail: encrypt", false, () =>
            {
                var fpe = new EmailFpe(Key(32));

                return Do(() => fpe.Encrypt("someone.with.a.name@example.com"));
            });

            yield return new("ff1 e-mail: decrypt", false, () =>
            {
                var fpe = new EmailFpe(Key(32));
                var encrypted = fpe.Encrypt("someone.with.a.name@example.com");

                return Do(() => fpe.Decrypt(encrypted));
            });

            // ---- Argon2id: the UTF-8 bytes of the password
            var argon = new Argon2idPasswordHasher(Options.Create(new Argon2PasswordHasherOptions { MemoryKb = 8192, Iterations = 1 }), random);

            yield return new("argon2id: hash", false, () => Do(() => argon.Hash("correct horse battery staple")));

            yield return new("argon2id: verify", false, () =>
            {
                var record = argon.Hash("correct horse battery staple");

                return Do(() => Assert.True(argon.Verify("correct horse battery staple", record)));
            });

            yield return new("argon2id: verify of another password", false, () =>
            {
                var record = argon.Hash("correct horse battery staple");

                return Do(() => Assert.False(argon.Verify("another password", record)));
            });

            // ---- a protected secret where the platform has no pages for it: the array is the secret
            var withoutPages = new ProtectedSecretOptions { WithoutSystemPages = true };

            yield return new("protected secret (array): create, read, dispose", false, () => Do(() =>
            {
                using var secret = ProtectedSecret.Create(Data, withoutPages);

                Assert.True(secret.Expose(Data, static (bytes, data) => bytes.SequenceEqual(data)));
            }));

            yield return new("protected secret (array): the initializer fails after it wrote", true, () => Do(() =>
                ProtectedSecret.Create(64, 0, static (bytes, _) =>
                {
                    bytes.Fill(7);

                    throw new InvalidOperationException("the initializer failed");
                }, withoutPages)));

            yield return new("protected secret (array): a required protection is missing", true, () => Do(() =>
                ProtectedSecret.Create(Data, new ProtectedSecretOptions { WithoutSystemPages = true, Required = SecretProtection.SystemPages })));

            yield return new("protected secret: the key of an AEAD", false, () =>
            {
                var key = ProtectedSecret.CreateRandom(32);

                return Do(() => aesGcmMicrosoft.Encrypt(key, Data));
            });

            // ---- a vault: the master key (here in an array, so that the ledger sees it), the derived key of each use and
            // the secret during a use
            yield return new("vault (master key in an array): create, seal, read, dispose", false, () => Do(() =>
            {
                using var vault = SecretVault.CreateWith(withoutPages);
                using var secret = vault.Seal(Data);

                Assert.True(secret.Holds(Data));
            }));

            // the master key is written before the vault sees that the system gave no pages for it
            yield return new("vault (master key in an array): the default options refuse it", true, () => Do(() =>
                SecretVault.Create(new SecretVaultOptions { WithoutSystemPages = true })));

            yield return new("vault: seal a random secret, read", false, () =>
            {
                var vault = SecretVault.Create();

                return Do(() =>
                {
                    using var secret = vault.SealRandom(64);

                    using var open = secret.Open();

                    Assert.Equal(64, open.Length);
                });
            });

            // the random bytes exist already when the vault reads its master key
            yield return new("vault: a random secret, and the master key does not open", true, () =>
            {
                var store = new CountingSecretStore(new byte[SecretVault.MasterKeySizeInBytes]) { FailTheNextOpenWith = new InvalidOperationException("the system refused") };
                var vault = new SecretVault(new ProtectedSecret(store, SecretVault.MasterKeySizeInBytes));

                return Do(() => vault.SealRandom(64));
            });

            yield return new("vault: a read", false, () =>
            {
                var vault = SecretVault.Create();
                var secret = vault.Seal(Data);

                return Do(() =>
                {
                    using var access = secret.Open();

                    Assert.True(access.Span.SequenceEqual(Data));
                });
            });

            yield return new("vault: the code under a read fails", true, () =>
            {
                var vault = SecretVault.Create();
                var secret = vault.Seal(Data);

                return Do(() =>
                {
                    using var access = secret.Open();

                    throw new InvalidOperationException("the code under the read failed, with " + access.Length + " bytes open");
                });
            });

            yield return new("vault: a damaged record", true, () =>
            {
                var vault = SecretVault.Create();
                var secret = vault.Seal(Data);

                secret.Record[60] ^= 1;

                return Do(() => { using var open = secret.Open(); });
            });

            yield return new("vault: a sealed secret as the key of an AEAD", false, () =>
            {
                var vault = SecretVault.Create();
                var key = vault.SealRandom(32);

                return Do(() => aesGcmMicrosoft.Encrypt(key, Data));
            });

            // ---- the secret of the caller as an array
            yield return new("ISecret.GetBytes", false, () =>
            {
                var key = Key(32);

                return () => [key.GetBytes()];
            });

            // ---- key pairs: the caller gets the private key
            var generators = new List<(string Name, IAsymmetricKeyPairGenerator Generator)>
            {
                ("ecdh", new EcdhKeysGenerator()),
                ("ed25519", new Ed25519KeysGenerator()),
                ("x25519", new X25519KeysGenerator()),
                ("ml-kem", new MlKemKeysGenerator()),
                ("ml-dsa", new MlDsaKeysGenerator()),
                ("slh-dsa", new SlhDsaKeysGenerator()),
                ("hss", new HssKeysGenerator()),
            };

            var kems = new List<(string Name, IEncapsulation Kem, IAsymmetricKeyPairGenerator Generator)>
            {
                ("ml-kem", new MlKemEncapsulation(), new MlKemKeysGenerator()),
            };

#pragma warning disable SYSLIB5006 // ML-KEM of the platform is experimental on net10.0
            if (PlatformSupport.Has(PlatformFeature.MlKem))
            {
                generators.Add(("ml-kem (platform)", new MicrosoftMlKemKeysGenerator()));
                kems.Add(("ml-kem (platform)", new MicrosoftMlKemEncapsulation(), new MicrosoftMlKemKeysGenerator()));
            }

#if NET11_0_OR_GREATER
            if (PlatformSupport.Has(PlatformFeature.CompositeMlKem))
            {
                generators.Add(("composite ml-kem", new CompositeMlKemKeysGenerator()));
                kems.Add(("composite ml-kem", new CompositeMlKemEncapsulation(), new CompositeMlKemKeysGenerator()));
            }
#endif
#pragma warning restore SYSLIB5006

            foreach (var (generatorName, generator) in generators)
            {
                yield return new(generatorName + ": generate a key pair", false, () => () => [generator.GenerateKeyPair().Private.Content]);
            }

            // ---- KEM: the caller gets the shared secret
            foreach (var (kemName, kem, generator) in kems)
            {
                yield return new(kemName + ": encapsulate", false, () =>
                {
                    var pair = generator.GenerateKeyPair();

                    return () => [kem.Encapsulate(pair.Public).SharedSecret];
                });

                yield return new(kemName + ": decapsulate", false, () =>
                {
                    var pair = generator.GenerateKeyPair();
                    var encapsulation = kem.Encapsulate(pair.Public).Encapsulation;

                    return () => [kem.Decapsulate(pair.Private, encapsulation)];
                });

                yield return new(kemName + ": decapsulate with a secret", false, () =>
                {
                    var pair = generator.GenerateKeyPair();
                    var encapsulation = kem.Encapsulate(pair.Public).Encapsulation;

                    return () => [kem.Decapsulate(new Secret(pair.Private.Content), encapsulation)];
                });

                yield return new(kemName + ": decapsulate with a secret, and the encapsulation is too short", true, () =>
                {
                    var pair = generator.GenerateKeyPair();
                    var encapsulation = kem.Encapsulate(pair.Public).Encapsulation[..^1];

                    return () => [kem.Decapsulate(new Secret(pair.Private.Content), encapsulation)];
                });
            }

#if NET11_0_OR_GREATER
#pragma warning disable SYSLIB5009 // HPKE of the platform is experimental
            if (PlatformSupport.Has(PlatformFeature.Hpke))
            {
                yield return new("hpke: generate a key pair", false, () => () => [new MicrosoftHpke(PlatformSupport.HpkeSuite()).GenerateKeyPair().DecapsulationKey]);
            }
#pragma warning restore SYSLIB5009
#endif

            // ---- key agreement: the caller gets the shared secret
            foreach (var (agreementName, generator) in new (string, IAsymmetricKeyPairGenerator)[] { ("ecdh", new EcdhKeysGenerator()), ("x25519", new X25519KeysGenerator()) })
            {
                yield return new(agreementName + ": agree as the sender", false, () =>
                {
                    var pair = generator.GenerateKeyPair();

                    return () => [HybridKeyAgreement.Agree(pair.Public.Content, RecommendedSecureRandom.Instance).Item1];
                });

                yield return new(agreementName + ": agree as the recipient", false, () =>
                {
                    var pair = generator.GenerateKeyPair();
                    var ephemeral = HybridKeyAgreement.Agree(pair.Public.Content, RecommendedSecureRandom.Instance).Item2;

                    return () => [HybridKeyAgreement.Agree(pair.Private.Content, ephemeral)];
                });

                // ---- the hybrid scheme: two shared secrets, the combined secret and the key
                yield return new($"hybrid ({agreementName}): encrypt", false, () =>
                {
                    var classical = generator.GenerateKeyPair();
                    var pqc = new MlKemKeysGenerator().GenerateKeyPair();

                    return Do(() => new HybridEncryptor().Encrypt(Data, classical.Public, pqc.Public));
                });

                yield return new($"hybrid ({agreementName}): encrypt, and the KEM fails", true, () =>
                {
                    var classical = generator.GenerateKeyPair();
                    var pqc = new MlKemKeysGenerator().GenerateKeyPair();

                    return Do(() => new HybridEncryptor(new FailingKem()).Encrypt(Data, classical.Public, pqc.Public));
                });

                yield return new($"hybrid ({agreementName}): decrypt", false, () =>
                {
                    var classical = generator.GenerateKeyPair();
                    var pqc = new MlKemKeysGenerator().GenerateKeyPair();
                    var message = new HybridEncryptor().Encrypt(Data, classical.Public, pqc.Public);

                    return Do(() => new HybridDecryptor().Decrypt(message, classical.Private, pqc.Private));
                });

                yield return new($"hybrid ({agreementName}): decrypt with two secrets", false, () =>
                {
                    var classical = generator.GenerateKeyPair();
                    var pqc = new MlKemKeysGenerator().GenerateKeyPair();
                    var message = new HybridEncryptor().Encrypt(Data, classical.Public, pqc.Public);

                    return Do(() => new HybridDecryptor().Decrypt(message, new Secret(classical.Private.Content), new Secret(pqc.Private.Content)));
                });

                yield return new($"hybrid ({agreementName}): decrypt with two secrets, and the classical encapsulation is no key", true, () =>
                {
                    var classical = generator.GenerateKeyPair();
                    var pqc = new MlKemKeysGenerator().GenerateKeyPair();
                    var message = new HybridEncryptor().Encrypt(Data, classical.Public, pqc.Public);

                    var changed = new HybridCiphertext
                    {
                        ClassicalEncapsulation = [0x30],
                        PqcEncapsulation = message.PqcEncapsulation,
                        Ciphertext = message.Ciphertext,
                        Nonce = message.Nonce
                    };

                    return Do(() => new HybridDecryptor().Decrypt(changed, new Secret(classical.Private.Content), new Secret(pqc.Private.Content)));
                });

                yield return new($"hybrid ({agreementName}): decrypt, and the KEM fails", true, () =>
                {
                    var classical = generator.GenerateKeyPair();
                    var pqc = new MlKemKeysGenerator().GenerateKeyPair();
                    var message = new HybridEncryptor().Encrypt(Data, classical.Public, pqc.Public);

                    return Do(() => new HybridDecryptor(new FailingKem()).Decrypt(message, classical.Private, pqc.Private));
                });

                // a changed message fails twice: with the key of this version and with the key of the earlier one
                yield return new($"hybrid ({agreementName}): decrypt of a changed message", true, () =>
                {
                    var classical = generator.GenerateKeyPair();
                    var pqc = new MlKemKeysGenerator().GenerateKeyPair();
                    var message = new HybridEncryptor().Encrypt(Data, classical.Public, pqc.Public);

                    var changed = new HybridCiphertext
                    {
                        ClassicalEncapsulation = message.ClassicalEncapsulation,
                        PqcEncapsulation = message.PqcEncapsulation,
                        Ciphertext = Changed(message.Ciphertext),
                        Nonce = message.Nonce
                    };

                    return Do(() => new HybridDecryptor().Decrypt(changed, classical.Private, pqc.Private));
                });
            }

            // ---- the enveloped service: two shared secrets, the combined secret, the key encryption key, the data key
            PqcEnvelopedCryptoService Service(IAsymmetricKeyPair classical, IAsymmetricKeyPair pqc, IKeyDerivationFunction kdf = null, IEncapsulation kem = null)
            {
                return new PqcEnvelopedCryptoService(classical, pqc, kdf ?? new MicrosoftHkdfKeyDerivationFunction(), kem ?? new MlKemEncapsulation(), random);
            }

            yield return new("envelope: encrypt", false, () =>
            {
                var service = Service(new EcdhKeysGenerator().GenerateKeyPair(), new MlKemKeysGenerator().GenerateKeyPair());

                return Do(() => service.Encrypt(Data, Label));
            });

            yield return new("envelope: encrypt, and the KEM fails", true, () =>
            {
                var service = Service(new EcdhKeysGenerator().GenerateKeyPair(), new MlKemKeysGenerator().GenerateKeyPair(), kem: new FailingKem());

                return Do(() => service.Encrypt(Data, Label));
            });

            yield return new("envelope: encrypt, and the key derivation fails after it wrote", true, () =>
            {
                var service = Service(new EcdhKeysGenerator().GenerateKeyPair(), new MlKemKeysGenerator().GenerateKeyPair(), kdf: new KdfThatFailsAfterItWrote());

                return Do(() => service.Encrypt(Data, Label));
            });

            yield return new("envelope: decrypt", false, () =>
            {
                var service = Service(new EcdhKeysGenerator().GenerateKeyPair(), new MlKemKeysGenerator().GenerateKeyPair());
                var envelope = service.Encrypt(Data, Label);

                return Do(() => service.Decrypt(envelope));
            });

            yield return new("envelope: decrypt, and the key derivation fails after it wrote", true, () =>
            {
                var classical = new EcdhKeysGenerator().GenerateKeyPair();
                var pqc = new MlKemKeysGenerator().GenerateKeyPair();
                var envelope = Service(classical, pqc).Encrypt(Data, Label);
                var service = Service(classical, pqc, kdf: new KdfThatFailsAfterItWrote());

                return Do(() => service.Decrypt(envelope));
            });

            // the classical shared secret exists when the decapsulation fails; a short encapsulation of an envelope
            // from outside takes the same path
            yield return new("envelope: decrypt, and the KEM fails", true, () =>
            {
                var classical = new EcdhKeysGenerator().GenerateKeyPair();
                var pqc = new MlKemKeysGenerator().GenerateKeyPair();
                var envelope = Service(classical, pqc).Encrypt(Data, Label);
                var service = Service(classical, pqc, kem: new FailingKem());

                return Do(() => service.Decrypt(envelope));
            });

            // the key encryption key is right and the data key is unwrapped; then the data does not authenticate
            yield return new("envelope: decrypt of changed data", true, () =>
            {
                var service = Service(new EcdhKeysGenerator().GenerateKeyPair(), new MlKemKeysGenerator().GenerateKeyPair());
                var envelope = service.Encrypt(Data, Label);
                var changed = Copy(envelope, encrypted: Changed(envelope.Encrypted));

                return Do(() => service.Decrypt(changed));
            });

            // the unwrap fails with the key of this version, then with the key of the earlier one
            yield return new("envelope: decrypt of a changed wrapped key", true, () =>
            {
                var service = Service(new EcdhKeysGenerator().GenerateKeyPair(), new MlKemKeysGenerator().GenerateKeyPair());
                var envelope = service.Encrypt(Data, Label);
                var changed = Copy(envelope, wrappedDek: Changed(envelope.WrappedDek));

                return Do(() => service.Decrypt(changed));
            });

            // the key encryption key exists when the envelope is found to have no wrapped key
            yield return new("envelope: decrypt of an envelope without its wrapped key", true, () =>
            {
                var service = Service(new EcdhKeysGenerator().GenerateKeyPair(), new MlKemKeysGenerator().GenerateKeyPair());
                var envelope = service.Encrypt(Data, Label);

                var without = new PqcEnvelopedEncryptedData
                {
                    Encapsulation = envelope.Encapsulation,
                    ClassicalEncapsulation = envelope.ClassicalEncapsulation,
                    KekNonce = envelope.KekNonce,
                    KekTag = envelope.KekTag,
                    DataNonce = envelope.DataNonce,
                    DataTag = envelope.DataTag,
                    Encrypted = envelope.Encrypted,
                    Aad = envelope.Aad
                };

                return Do(() => service.Decrypt(without));
            });

            // ---- a signature with a private key that is a secret
            foreach (var name in SignerRow.Names)
            {
                yield return new($"signer {name}: sign with a secret", false, () =>
                {
                    var row = SignerRow.Create(name);
                    var key = new Secret(row.PrivateKey);

                    return Do(() => row.OfTheClass(Data, key));
                });

                // the key is in its buffer when the signer finds that it is no key
                yield return new($"signer {name}: sign with a secret that is no private key", true, () =>
                {
                    var row = SignerRow.Create(name);
                    var key = Key(85);

                    return Do(() => row.OfTheClass(Data, key));
                });
            }

            // ---- the rest
            yield return new("hss: sign", false, () =>
            {
                var pair = new HssKeysGenerator().GenerateKeyPair();

                return () => [new HssSigner().CreateSignature(Data, pair.Private.Content).UpdatedPrivateKey];
            });

            yield return new("hchacha20: sub-key as an array", false, () =>
            {
                var key = RandomNumberGenerator.GetBytes(32);
                var nonce = RandomNumberGenerator.GetBytes(16);

                return () => [HChaCha20.DeriveSubKey(key, nonce)];
            });

            foreach (var row in PdfSignersWithASecret().Concat(PfxReaders()))
            {
                yield return row;
            }

            // the signer of Bouncy Castle exports the private key of the certificate to give it to Bouncy Castle
            foreach (var algorithm in new[] { "rsa", "ecdsa" })
            {
                yield return new($"pdf signer of bouncy castle ({algorithm}): sign", false, () =>
                {
                    var certificate = algorithm == "rsa" ? TestCertificates.CreateRsa("CN=Wipe test") : TestCertificates.CreateEcdsa("CN=Wipe test");
                    var pdf = TestPdf.Create();

                    return Do(() => new BouncyCastlePdfSigner().Sign(pdf, new PdfSigningOptions { Certificate = certificate }));
                });
            }
        }

        // the private key of a PDF signature that comes from a secret: the import, and the two ways in which it fails
        private static IEnumerable<SecretWipeCase> PdfSignersWithASecret()
        {
            foreach (var name in new[] { "microsoft", "bouncy castle" })
            {
                foreach (var algorithm in new[] { "rsa", "ecdsa" })
                {
                    Func<byte[][]> Sign(byte[] key)
                    {
                        IPdfSigner signer = name == "microsoft" ? new MicrosoftPdfSigner() : new BouncyCastlePdfSigner();
                        var certificate = X509CertificateLoader.LoadCertificate((algorithm == "rsa" ? TestCertificates.Rsa : TestCertificates.Ecdsa).RawData);
                        var options = new PdfSigningOptions { Certificate = certificate, PrivateKey = new Secret(key) };
                        var pdf = TestPdf.Create();

                        return Do(() => signer.Sign(pdf, options));
                    }

                    yield return new($"pdf signer of {name} ({algorithm}): sign with a secret", false, () => Sign(PdfSigningWithSecretTests.Pkcs8(algorithm == "rsa" ? TestCertificates.Rsa : TestCertificates.Ecdsa)));
                    yield return new($"pdf signer of {name} ({algorithm}): sign with a secret that is no key", true, () => Sign(PdfSigningWithSecretTests.WrongKey(algorithm, "no key")));
                    yield return new($"pdf signer of {name} ({algorithm}): sign with the key of another certificate", true, () => Sign(PdfSigningWithSecretTests.WrongKey(algorithm, "another key of the type")));
                }
            }
        }

        // the password, the keys that it gives and the private key of a PFX file, and the failures at each of these moments
        private static IEnumerable<SecretWipeCase> PfxReaders()
        {
            var ecdsa = TestCertificates.Ecdsa;
            var certificate = PfxWriter.Certificate(ecdsa.RawData);
            var key = PdfSigningWithSecretTests.Pkcs8(ecdsa);
            var shrouded = PfxWriter.ShroudedKey(PfxWriter.Pbes2(), PfxWriter.EncryptPbes2(key));
            var wrongPadding = PfxWriter.ShroudedKey(PfxWriter.Pbes2(), PfxWriter.EncryptPbes2([.. key, .. new byte[32 - key.Length % 16]], padding: PaddingMode.None));

            foreach (var name in new[] { "microsoft", "bouncy castle" })
            {
                SecretWipeCase Row(string what, bool fails, byte[] pfx, string password) => new($"pfx reader of {name}: {what}", fails, () =>
                {
                    var vault = SecretVault.Create();

                    return Do(() => PfxFixture.Reader(name).Read(pfx, PfxReaderTests.Utf8(password), vault).Dispose());
                });

                byte[] Written(params byte[][] bags) => PfxWriter.File(PfxWriter.Sequence(PfxWriter.Plain(bags)));

                foreach (var file in new[] { "openssl-rsa", "openssl-legacy-ec" })
                {
                    yield return Row($"read {file}", false, PfxFixtures.Get(file).Bytes, "fixture");
                }

                yield return Row("a wrong password", true, PfxFixtures.Get("openssl-rsa").Bytes, "another");
                yield return Row("a key that is not encrypted", false, Written(certificate, PfxWriter.PlainKey(key)), PfxWriter.Password);
                yield return Row("no certificate for the key", true, Written(shrouded), PfxWriter.Password);
                yield return Row("a second key", true, Written(certificate, shrouded, shrouded), PfxWriter.Password);
                yield return Row("a key with a wrong padding", true, Written(certificate, wrongPadding), PfxWriter.Password);
                yield return Row("a certificate that is none, in an encrypted part", true,
                    PfxWriter.File(PfxWriter.Sequence(PfxWriter.Encrypted(PfxWriter.Pbes2(), PfxWriter.EncryptPbes2(PfxWriter.Sequence(PfxWriter.Certificate([1, 2, 3])))))), PfxWriter.Password);

                yield return new($"pfx reader of {name}: a file by its path", false, () =>
                {
                    var vault = SecretVault.Create();
                    var path = Path.Combine(Path.GetTempPath(), Path.GetRandomFileName());

                    return Do(() =>
                    {
                        File.WriteAllBytes(path, Written(certificate, PfxWriter.PlainKey(key)));

                        try
                        {
                            PfxFixture.Reader(name).Read(path, PfxReaderTests.Utf8(PfxWriter.Password), vault).Dispose();
                        }
                        finally
                        {
                            File.Delete(path);
                        }
                    });
                });
            }
        }

        private static PqcEnvelopedEncryptedData Copy(PqcEnvelopedEncryptedData source, byte[] encrypted = null, byte[] wrappedDek = null) => new()
        {
            Encrypted = encrypted ?? source.Encrypted,
            DataNonce = source.DataNonce,
            DataTag = source.DataTag,
            Encapsulation = source.Encapsulation,
            ClassicalEncapsulation = source.ClassicalEncapsulation,
            KekNonce = source.KekNonce,
            KekTag = source.KekTag,
            WrappedDek = wrappedDek ?? source.WrappedDek,
            Aad = source.Aad
        };
    }
}
