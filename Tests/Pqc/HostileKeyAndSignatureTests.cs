using System.Diagnostics.CodeAnalysis;
using System.Numerics;
using System.Security.Cryptography;
using System.Text;
using DevOnBike.Heimdall.Cryptography;
using DevOnBike.Heimdall.Cryptography.Abstractions;
using DevOnBike.Heimdall.Cryptography.Contracts;
using DevOnBike.Heimdall.Exceptions;
using DevOnBike.Heimdall.PostQuantumCryptography;
using DevOnBike.Heimdall.PostQuantumCryptography.Abstractions;
using DevOnBike.Heimdall.PostQuantumCryptography.Contracts;
using DevOnBike.Heimdall.Randomization;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Asn1.X9;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Pqc.Crypto.Lms;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.X509;
using static DevOnBike.Security.Tests.Pqc.EphemeralKeyEncodings;
using Ed25519Signer = DevOnBike.Heimdall.PostQuantumCryptography.Ed25519Signer;
using HssSigner = DevOnBike.Heimdall.PostQuantumCryptography.HssSigner;

namespace DevOnBike.Security.Tests.Pqc
{
    /// <summary>
    /// Hostile-input tests for the code paths that take keys, signatures and
    /// encapsulations from outside. They RECORD THE CURRENT BEHAVIOUR: an exact
    /// exception type or a <c>false</c> result, so that a later change is visible.
    /// A pinned behaviour is not a statement that the behaviour is right - the
    /// surprising ones carry a "records current behaviour" comment.
    /// Random bytes come from <c>new Random(20261222)</c>; keys are generated once
    /// per run and never mutated (every test clones before it damages anything).
    /// </summary>
    [Experimental("SYSLIB5006")]
    public sealed class HostileKeyAndSignatureTests
    {
        private const int Seed = 20261222;

        /// <summary>
        /// The .NET classes on the OpenSSL back end throw a private subclass (<c>OpenSslCryptographicException</c>)
        /// where Windows throws <see cref="CryptographicException"/> itself, so the base type is what is pinned.
        /// A failed authentication tag has its own subclass and its own assertions; it does not count here.
        /// </summary>
        private static void ThrowsCryptographic(Action action)
        {
            var exception = Assert.ThrowsAny<CryptographicException>(action);

            Assert.IsNotType<AuthenticationTagMismatchException>(exception);
        }
        private const int MlKem768CiphertextLength = 1088;

        private static readonly byte[] Data = Encoding.UTF8.GetBytes("message under a signature that must not be forged");
        private static readonly byte[] Plaintext = Encoding.UTF8.GetBytes("hybrid payload");
        private static readonly byte[] Aad = "record-42"u8.ToArray();

        // ------------------------------------------------------------------
        // fixtures
        // ------------------------------------------------------------------

        private sealed record SignerCase(
            Func<byte[], byte[], byte[], bool> Verify,
            byte[] PublicKey,
            byte[] PrivateKey,
            byte[] Signature);

        private static readonly Lazy<SignerCase> EdCase = new(() =>
        {
            var keyPair = new Ed25519KeysGenerator().GenerateKeyPair();
            var signer = new Ed25519Signer();

            return new SignerCase(signer.VerifySignature, keyPair.Public.Content, keyPair.Private.Content, signer.CreateSignature(Data, keyPair));
        });

        private static readonly Lazy<SignerCase> MlDsaCase = new(() =>
        {
            var keyPair = new MlDsaKeysGenerator().GenerateKeyPair();
            var signer = new MlDsaSigner();

            return new SignerCase(signer.VerifySignature, keyPair.Public.Content, keyPair.Private.Content, signer.CreateSignature(Data, keyPair));
        });

        // the fast "f" parameter set, as in SlhDsaTests; the library default is the "s" set
        private static readonly Lazy<SignerCase> SlhDsaCase = new(() =>
        {
            var keyPair = new SlhDsaKeysGenerator(RecommendedSecureRandom.Instance, SlhDsaParameters.slh_dsa_sha2_128f).GenerateKeyPair();
            var signer = new SlhDsaSigner(RecommendedSecureRandom.Instance, SlhDsaParameters.slh_dsa_sha2_128f);

            return new SignerCase(signer.VerifySignature, keyPair.Public.Content, keyPair.Private.Content, signer.CreateSignature(Data, keyPair));
        });

        // tree height 5, as in HssTests
        private static readonly Lazy<SignerCase> HssCase = new(() =>
        {
            var keyPair = new HssKeysGenerator(
                RecommendedSecureRandom.Instance,
                new LmsParameters(LMSigParameters.lms_sha256_n32_h5, LMOtsParameters.sha256_n32_w4)).GenerateKeyPair();
            var signer = new HssSigner();

            return new SignerCase(signer.VerifySignature, keyPair.Public.Content, keyPair.Private.Content, signer.CreateSignature(Data, keyPair.Private.Content).Signature);
        });

        private static readonly Lazy<SignerCase> MicrosoftMlDsaCase = new(() =>
        {
            using var key = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa87);

            var signer = new MicrosoftMlDsaSigner();
            var privateKey = key.ExportPkcs8PrivateKey();

            return new SignerCase(signer.VerifySignature, key.ExportSubjectPublicKeyInfo(), privateKey, signer.CreateSignature(Data, privateKey));
        });

        private static readonly Lazy<IAsymmetricKeyPair> MlKem = new(() => new MlKemKeysGenerator().GenerateKeyPair());
        private static readonly Lazy<IAsymmetricKeyPair> Ec = new(() => new EcdhKeysGenerator().GenerateKeyPair());
        private static readonly Lazy<IAsymmetricKeyPair> X25519 = new(() => new X25519KeysGenerator().GenerateKeyPair());

        // a valid ephemeral key (and the secret it agrees on) for each classical recipient key
        private static readonly Lazy<(byte[] SharedSecret, byte[] EphemeralPublicKey)> EcEphemeral =
            new(() => HybridKeyAgreement.Agree(Ec.Value.Public.Content, RecommendedSecureRandom.Instance));

        private static readonly Lazy<(byte[] SharedSecret, byte[] EphemeralPublicKey)> X25519Ephemeral =
            new(() => HybridKeyAgreement.Agree(X25519.Value.Public.Content, RecommendedSecureRandom.Instance));

        private static readonly Lazy<IHybridCiphertext> EcHybrid =
            new(() => new HybridEncryptor().Encrypt(Plaintext, Ec.Value.Public, MlKem.Value.Public));

        private static readonly Lazy<IHybridCiphertext> X25519Hybrid =
            new(() => new HybridEncryptor().Encrypt(Plaintext, X25519.Value.Public, MlKem.Value.Public));

        private static readonly Lazy<PqcEnvelopedCryptoService> Envelope = new(() => new PqcEnvelopedCryptoService(
            Ec.Value,
            MlKem.Value,
            new Sp800108HmacCounterKeyDerivationFunction(),
            new MlKemEncapsulation(),
            new DefaultRandom()));

        private static readonly Lazy<PqcEnvelopedEncryptedData> Enveloped = new(() => Envelope.Value.Encrypt(Plaintext, Aad));

        public static TheoryData<string> AllSigners => new()
        {
            nameof(Ed25519Signer), nameof(MlDsaSigner), nameof(SlhDsaSigner), nameof(HssSigner), nameof(MicrosoftMlDsaSigner)
        };

        /// <summary>
        /// The Bouncy Castle signers that read the public key as DER SubjectPublicKeyInfo.
        /// </summary>
        public static TheoryData<string> BouncyCastleSigners => new()
        {
            nameof(Ed25519Signer), nameof(MlDsaSigner), nameof(SlhDsaSigner)
        };

        public static TheoryData<string> Kems => new()
        {
            nameof(MlKemEncapsulation), nameof(MicrosoftMlKemEncapsulation)
        };

        /// <summary>
        /// Returns null for a platform-native signer the runtime does not support.
        /// </summary>
        private static SignerCase Signer(string name)
        {
            return name switch
            {
                nameof(Ed25519Signer) => EdCase.Value,
                nameof(MlDsaSigner) => MlDsaCase.Value,
                nameof(SlhDsaSigner) => SlhDsaCase.Value,
                nameof(HssSigner) => HssCase.Value,
                nameof(MicrosoftMlDsaSigner) => MLDsa.IsSupported ? MicrosoftMlDsaCase.Value : null,
                _ => throw new ArgumentOutOfRangeException(nameof(name), name, null)
            };
        }

        /// <summary>
        /// Returns null for the platform-native KEM when the runtime does not support ML-KEM.
        /// </summary>
        private static IEncapsulation Kem(string name)
        {
            return name switch
            {
                nameof(MlKemEncapsulation) => new MlKemEncapsulation(),
                nameof(MicrosoftMlKemEncapsulation) => MLKem.IsSupported ? new MicrosoftMlKemEncapsulation() : null,
                _ => throw new ArgumentOutOfRangeException(nameof(name), name, null)
            };
        }

        /// <summary>
        /// Well-formed public keys, one per algorithm, to hand to the wrong consumer.
        /// </summary>
        private static Dictionary<string, byte[]> PublicKeysByAlgorithm()
        {
            return new Dictionary<string, byte[]>
            {
                [nameof(Ed25519Signer)] = EdCase.Value.PublicKey,
                [nameof(MlDsaSigner)] = MlDsaCase.Value.PublicKey,
                [nameof(SlhDsaSigner)] = SlhDsaCase.Value.PublicKey,
                ["ML-KEM"] = MlKem.Value.Public.Content,
                ["EC"] = Ec.Value.Public.Content,
                ["X25519"] = X25519.Value.Public.Content,
            };
        }

        // ------------------------------------------------------------------
        // 1. VerifySignature: hostile signatures
        // ------------------------------------------------------------------

        [Theory]
        [MemberData(nameof(AllSigners))]
        public void Signer_Should_ReturnTrue_ForUntouchedSignature(string name)
        {
            var signer = Signer(name);

            if (signer == null)
            {
                return; // platform without the algorithm
            }

            // the baseline: every "false" below is only meaningful because this is true
            Assert.True(signer.Verify(Data, signer.Signature, signer.PublicKey));
        }

        [Theory]
        [MemberData(nameof(AllSigners))]
        public void Signer_Should_ReturnFalse_ForEmptySignature(string name)
        {
            var signer = Signer(name);

            if (signer == null)
            {
                return;
            }

            Assert.False(signer.Verify(Data, [], signer.PublicKey));
        }

        [Theory]
        [MemberData(nameof(AllSigners))]
        public void Signer_Should_ReturnFalse_ForTruncatedSignature(string name)
        {
            var signer = Signer(name);

            if (signer == null)
            {
                return;
            }

            // every prefix for Ed25519 (64 bytes) and HSS (2352 bytes), a sample for ML-DSA and SLH-DSA
            var lengths = signer.Signature.Length <= 4096 ? AllPrefixes(signer.Signature) : SamplePrefixes(signer.Signature);

            foreach (var length in lengths)
            {
                Assert.False(signer.Verify(Data, signer.Signature[..length], signer.PublicKey), $"prefix of {length} bytes");
            }
        }

        [Theory]
        [MemberData(nameof(AllSigners))]
        public void Signer_Should_ReturnFalse_ForSignatureWithOneExtraByte(string name)
        {
            var signer = Signer(name);

            if (signer == null)
            {
                return;
            }

            Assert.False(signer.Verify(Data, Append(signer.Signature, 0x00), signer.PublicKey));
            Assert.False(signer.Verify(Data, Append(signer.Signature, 0xFF), signer.PublicKey));
        }

        [Theory]
        [MemberData(nameof(AllSigners))]
        public void Signer_Should_ReturnFalse_ForRandomSignatureOfRightLength(string name)
        {
            var signer = Signer(name);

            if (signer == null)
            {
                return;
            }

            var random = new Random(Seed);
            var length = signer.Signature.Length;

            for (var i = 0; i < 8; i++)
            {
                Assert.False(signer.Verify(Data, RandomBytes(random, length), signer.PublicKey));
            }

            Assert.False(signer.Verify(Data, new byte[length], signer.PublicKey));
            Assert.False(signer.Verify(Data, Filled(length, 0xFF), signer.PublicKey));
        }

        // records current behaviour: NullReferenceException from inside Bouncy Castle, not an argument error
        [Theory]
        [MemberData(nameof(BouncyCastleSigners))]
        public void BouncyCastleSigner_Should_ThrowNullReferenceException_ForNullSignature(string name)
        {
            var signer = Signer(name);

            Assert.Throws<NullReferenceException>(() => signer.Verify(Data, null, signer.PublicKey));
        }

        // records current behaviour: null data is read as the empty message, so a signature over "" verifies for null
        [Fact]
        public void MlDsaSigner_Should_ReturnTrue_ForNullDataWhenSignatureCoversEmptyMessage()
        {
            var keyPair = new MlDsaKeysGenerator().GenerateKeyPair();
            var signer = new MlDsaSigner();
            var signatureOverEmpty = signer.CreateSignature([], keyPair);

            Assert.True(signer.VerifySignature(null, signatureOverEmpty, keyPair.Public.Content));
            Assert.False(MlDsaCase.Value.Verify(null, MlDsaCase.Value.Signature, MlDsaCase.Value.PublicKey));
        }

        // records current behaviour: null data is read as the empty message (same as MlDsaSigner)
        [Fact]
        public void SlhDsaSigner_Should_ReturnTrue_ForNullDataWhenSignatureCoversEmptyMessage()
        {
            var keyPair = new SlhDsaKeysGenerator(RecommendedSecureRandom.Instance, SlhDsaParameters.slh_dsa_sha2_128f).GenerateKeyPair();
            var signer = new SlhDsaSigner(RecommendedSecureRandom.Instance, SlhDsaParameters.slh_dsa_sha2_128f);
            var signatureOverEmpty = signer.CreateSignature([], keyPair);

            Assert.True(signer.VerifySignature(null, signatureOverEmpty, keyPair.Public.Content));
            Assert.False(SlhDsaCase.Value.Verify(null, SlhDsaCase.Value.Signature, SlhDsaCase.Value.PublicKey));
        }

        // records current behaviour: NullReferenceException (data.Length in Ed25519Signer), unlike the two signers above
        [Fact]
        public void Ed25519Signer_Should_ThrowNullReferenceException_ForNullData()
        {
            var signer = EdCase.Value;

            Assert.Throws<NullReferenceException>(() => signer.Verify(null, signer.Signature, signer.PublicKey));
        }

        [Fact]
        public void Ed25519Signer_Should_ReturnFalse_ForSignatureWithNonCanonicalScalar()
        {
            // S' = S + L is the same scalar mod L; RFC 8032 requires S < L, otherwise signatures are malleable
            var signer = EdCase.Value;
            var order = new BigInteger(Convert.FromHexString("edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010"), isUnsigned: true);
            var scalar = new BigInteger(signer.Signature.AsSpan(32, 32), isUnsigned: true) + order;
            var encoded = scalar.ToByteArray(isUnsigned: true);
            var malleated = signer.Signature[..32].Concat(new byte[32]).ToArray();

            Assert.True(encoded.Length <= 32); // S < L < 2^253, so S + L still fits in 32 bytes
            encoded.CopyTo(malleated, 32);

            Assert.False(signer.Verify(Data, malleated, signer.PublicKey));
        }

        // ------------------------------------------------------------------
        // 1. VerifySignature: hostile public keys (Bouncy Castle signers)
        // ------------------------------------------------------------------

        [Theory]
        [MemberData(nameof(BouncyCastleSigners))]
        public void BouncyCastleSigner_Should_ThrowArgumentException_ForEmptyPublicKey(string name)
        {
            var signer = Signer(name);

            Assert.Throws<ArgumentException>(() => signer.Verify(Data, signer.Signature, []));
        }

        // records current behaviour: NullReferenceException from PublicKeyFactory.CreateKey(null), not ArgumentNullException
        [Theory]
        [MemberData(nameof(BouncyCastleSigners))]
        public void BouncyCastleSigner_Should_ThrowNullReferenceException_ForNullPublicKey(string name)
        {
            var signer = Signer(name);

            Assert.Throws<NullReferenceException>(() => signer.Verify(Data, signer.Signature, null));
        }

        [Theory]
        [MemberData(nameof(BouncyCastleSigners))]
        public void BouncyCastleSigner_Should_ThrowArgumentException_ForTruncatedPublicKey(string name)
        {
            var signer = Signer(name);

            // every prefix for Ed25519 (44 bytes) and SLH-DSA (50 bytes), a sample for ML-DSA (2614 bytes)
            var lengths = signer.PublicKey.Length <= 128 ? AllPrefixes(signer.PublicKey) : SamplePrefixes(signer.PublicKey);

            foreach (var length in lengths)
            {
                Assert.Throws<ArgumentException>(() => signer.Verify(Data, signer.Signature, signer.PublicKey[..length]));
            }
        }

        [Theory]
        [MemberData(nameof(BouncyCastleSigners))]
        public void BouncyCastleSigner_Should_ThrowArgumentException_ForPublicKeyWithOneExtraByte(string name)
        {
            var signer = Signer(name);

            Assert.Throws<ArgumentException>(() => signer.Verify(Data, signer.Signature, Append(signer.PublicKey, 0x00)));
        }

        [Theory]
        [MemberData(nameof(BouncyCastleSigners))]
        public void BouncyCastleSigner_Should_ThrowArgumentException_ForRandomPublicKey(string name)
        {
            var signer = Signer(name);
            var random = new Random(Seed);

            foreach (var length in RandomKeyLengths(random, signer.PublicKey.Length))
            {
                var key = RandomBytes(random, length);

                Assert.Throws<ArgumentException>(() => signer.Verify(Data, signer.Signature, key));
            }
        }

        [Theory]
        [MemberData(nameof(BouncyCastleSigners))]
        public void BouncyCastleSigner_Should_ThrowArgumentException_ForPrivateKeyAsPublicKey(string name)
        {
            var signer = Signer(name);

            Assert.Throws<ArgumentException>(() => signer.Verify(Data, signer.Signature, signer.PrivateKey));
        }

        // records current behaviour: InvalidCastException - the key parses, then an unchecked cast to the expected key type fails
        [Theory]
        [MemberData(nameof(BouncyCastleSigners))]
        public void BouncyCastleSigner_Should_ThrowInvalidCastException_ForPublicKeyOfAnotherAlgorithm(string name)
        {
            var signer = Signer(name);

            foreach (var (algorithm, foreignKey) in PublicKeysByAlgorithm())
            {
                if (algorithm == name)
                {
                    continue;
                }

                Assert.Throws<InvalidCastException>(() => signer.Verify(Data, signer.Signature, foreignKey));
            }

            // an HSS public key is not DER at all, so it fails earlier, as malformed input
            Assert.Throws<ArgumentException>(() => signer.Verify(Data, signer.Signature, HssCase.Value.PublicKey));
        }

        [Fact]
        public void MlDsaSigner_Should_ThrowArgumentException_ForKeyOfAnotherParameterSet()
        {
            // an ML-DSA-44 key and its valid signature, given to the default (ML-DSA-87) signer
            var keyPair = new MlDsaKeysGenerator(RecommendedSecureRandom.Instance, MLDsaParameters.ml_dsa_44).GenerateKeyPair();
            var weaker = new MlDsaSigner(RecommendedSecureRandom.Instance, MLDsaParameters.ml_dsa_44);
            var signature = weaker.CreateSignature(Data, keyPair);

            Assert.True(weaker.VerifySignature(Data, signature, keyPair.Public.Content));
            Assert.Throws<ArgumentException>(() => new MlDsaSigner().VerifySignature(Data, signature, keyPair.Public.Content));
        }

        [Fact]
        public void SlhDsaSigner_Should_ThrowArgumentException_ForKeyOfAnotherParameterSet()
        {
            // the fixture is SLH-DSA-SHA2-128f; the default signer is SLH-DSA-SHA2-128s
            var signer = SlhDsaCase.Value;

            Assert.Throws<ArgumentException>(() => new SlhDsaSigner().VerifySignature(Data, signer.Signature, signer.PublicKey));
        }

        // records current behaviour: Bouncy Castle reads BER, so one key has many accepted encodings (the platform signer rejects this one)
        [Fact]
        public void MlDsaSigner_Should_ReturnTrue_ForBerEncodedPublicKey()
        {
            var signer = MlDsaCase.Value;
            var ber = ToIndefiniteLengthBer(signer.PublicKey);

            Assert.NotEqual(signer.PublicKey, ber);
            Assert.True(signer.Verify(Data, signer.Signature, ber));
        }

        /// <summary>
        /// The eight points of small order (identity, order 2, 4, 4, 8, 8) and the
        /// non-canonical encodings of y = 0 and y = 1. With such a key the forgery
        /// R = identity, S = 0 would verify for every message if the key were accepted.
        /// </summary>
        [Theory]
        [InlineData("0100000000000000000000000000000000000000000000000000000000000000")] // identity
        [InlineData("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f")] // order 2
        [InlineData("0000000000000000000000000000000000000000000000000000000000000000")] // order 4
        [InlineData("0000000000000000000000000000000000000000000000000000000000000080")] // order 4, sign bit set
        [InlineData("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05")] // order 8
        [InlineData("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a")] // order 8
        [InlineData("edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f")] // y = p, non-canonical 0
        [InlineData("eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f")] // y = p + 1, non-canonical 1
        public void Ed25519Signer_Should_ThrowArgumentException_ForSmallOrderPublicKey(string pointHex)
        {
            var signer = EdCase.Value;
            var key = ReplaceTail(signer.PublicKey, Convert.FromHexString(pointHex));
            var forgery = new byte[64];

            forgery[0] = 1; // R = identity, S = 0

            Assert.Throws<ArgumentException>(() => signer.Verify(Data, forgery, key));
            Assert.Throws<ArgumentException>(() => signer.Verify(Data, signer.Signature, key));
        }

        // ------------------------------------------------------------------
        // 1. VerifySignature: MicrosoftMlDsaSigner (differs from MlDsaSigner in every exception type)
        // ------------------------------------------------------------------

        // implementations differ: MlDsaSigner throws ArgumentException for the same malformed keys
        [Fact]
        public void MicrosoftMlDsaSigner_Should_ThrowCryptographicException_ForMalformedPublicKey()
        {
            if (!MLDsa.IsSupported)
            {
                return; // platform without ML-DSA support
            }

            var signer = MicrosoftMlDsaCase.Value;
            var random = new Random(Seed);

            ThrowsCryptographic(() => signer.Verify(Data, signer.Signature, []));
            ThrowsCryptographic(() => signer.Verify(Data, signer.Signature, Append(signer.PublicKey, 0x00)));
            ThrowsCryptographic(() => signer.Verify(Data, signer.Signature, signer.PrivateKey));

            foreach (var length in SamplePrefixes(signer.PublicKey))
            {
                ThrowsCryptographic(() => signer.Verify(Data, signer.Signature, signer.PublicKey[..length]));
            }

            foreach (var length in RandomKeyLengths(random, signer.PublicKey.Length))
            {
                var key = RandomBytes(random, length);

                ThrowsCryptographic(() => signer.Verify(Data, signer.Signature, key));
            }
        }

        // implementations differ: MlDsaSigner throws InvalidCastException here
        [Fact]
        public void MicrosoftMlDsaSigner_Should_ThrowCryptographicException_ForPublicKeyOfAnotherAlgorithm()
        {
            if (!MLDsa.IsSupported)
            {
                return;
            }

            var signer = MicrosoftMlDsaCase.Value;

            foreach (var (algorithm, foreignKey) in PublicKeysByAlgorithm())
            {
                if (algorithm == nameof(MlDsaSigner))
                {
                    continue;
                }

                ThrowsCryptographic(() => signer.Verify(Data, signer.Signature, foreignKey));
            }

            ThrowsCryptographic(() => signer.Verify(Data, signer.Signature, HssCase.Value.PublicKey));
        }

        // implementations differ: MlDsaSigner throws NullReferenceException for a null key or signature and reads null data as ""
        [Fact]
        public void MicrosoftMlDsaSigner_Should_ThrowArgumentNullException_ForNullInput()
        {
            if (!MLDsa.IsSupported)
            {
                return;
            }

            var signer = MicrosoftMlDsaCase.Value;

            Assert.Throws<ArgumentNullException>(() => signer.Verify(Data, signer.Signature, null));
            Assert.Throws<ArgumentNullException>(() => signer.Verify(Data, null, signer.PublicKey));
            Assert.Throws<ArgumentNullException>(() => signer.Verify(null, signer.Signature, signer.PublicKey));
        }

        // records current behaviour: the signer has no parameter set of its own, so a weaker ML-DSA-44 key verifies (MlDsaSigner refuses it)
        [Fact]
        public void MicrosoftMlDsaSigner_Should_ReturnTrue_ForKeyOfAnotherParameterSet()
        {
            if (!MLDsa.IsSupported)
            {
                return;
            }

            using var key = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa44);

            var signer = new MicrosoftMlDsaSigner();
            var signature = signer.CreateSignature(Data, key.ExportPkcs8PrivateKey());

            Assert.True(signer.VerifySignature(Data, signature, key.ExportSubjectPublicKeyInfo()));
        }

        // implementations differ: MlDsaSigner accepts the same BER-encoded key
        [Fact]
        public void MicrosoftMlDsaSigner_Should_ThrowCryptographicException_ForBerEncodedPublicKey()
        {
            if (!MLDsa.IsSupported)
            {
                return;
            }

            var signer = MicrosoftMlDsaCase.Value;

            ThrowsCryptographic(() => signer.Verify(Data, signer.Signature, ToIndefiniteLengthBer(signer.PublicKey)));
        }

        // ------------------------------------------------------------------
        // 1. VerifySignature: MicrosoftSlhDsaSigner
        // Only the behaviour of a runtime WITHOUT SLH-DSA is recorded: no machine with
        // SLH-DSA support was available, so nothing is asserted about such a platform.
        // ------------------------------------------------------------------

        // records current behaviour: the platform check comes after the outer DER length check, so a well-formed key of any algorithm reports "not supported"
        [Fact]
        public void MicrosoftSlhDsaSigner_Should_ThrowPlatformNotSupportedException_ForWellFormedKeyWhenPlatformLacksSlhDsa()
        {
            if (SlhDsa.IsSupported)
            {
                return; // behaviour with SLH-DSA support is not recorded
            }

            var signer = new MicrosoftSlhDsaSigner();
            var fixture = SlhDsaCase.Value;

            Assert.Throws<PlatformNotSupportedException>(() => signer.VerifySignature(Data, fixture.Signature, fixture.PublicKey));
            Assert.Throws<PlatformNotSupportedException>(() => signer.VerifySignature(Data, fixture.Signature, EdCase.Value.PublicKey));
        }

        [Fact]
        public void MicrosoftSlhDsaSigner_Should_ThrowCryptographicException_ForMalformedPublicKeyWhenPlatformLacksSlhDsa()
        {
            if (SlhDsa.IsSupported)
            {
                return; // behaviour with SLH-DSA support is not recorded
            }

            var signer = new MicrosoftSlhDsaSigner();
            var fixture = SlhDsaCase.Value;
            var random = new Random(Seed);

            ThrowsCryptographic(() => signer.VerifySignature(Data, fixture.Signature, Array.Empty<byte>()));
            ThrowsCryptographic(() => signer.VerifySignature(Data, fixture.Signature, fixture.PublicKey[..^1]));
            ThrowsCryptographic(() => signer.VerifySignature(Data, fixture.Signature, Append(fixture.PublicKey, 0x00)));
            ThrowsCryptographic(() => signer.VerifySignature(Data, fixture.Signature, RandomBytes(random, fixture.PublicKey.Length)));
            Assert.Throws<ArgumentNullException>(() => signer.VerifySignature(Data, fixture.Signature, (byte[])null));
        }

        // ------------------------------------------------------------------
        // 1. VerifySignature: HssSigner (never throws: a catch-all turns every failure into false)
        // ------------------------------------------------------------------

        [Fact]
        public void HssSigner_Should_ReturnFalse_ForMalformedPublicKey()
        {
            var signer = HssCase.Value;
            var random = new Random(Seed);

            Assert.False(signer.Verify(Data, signer.Signature, []));
            Assert.False(signer.Verify(Data, signer.Signature, Append(signer.PublicKey, 0x00)));
            Assert.False(signer.Verify(Data, signer.Signature, signer.PrivateKey));

            foreach (var length in AllPrefixes(signer.PublicKey))
            {
                Assert.False(signer.Verify(Data, signer.Signature, signer.PublicKey[..length]), $"prefix of {length} bytes");
            }

            foreach (var length in RandomKeyLengths(random, signer.PublicKey.Length))
            {
                Assert.False(signer.Verify(Data, signer.Signature, RandomBytes(random, length)));
            }
        }

        [Fact]
        public void HssSigner_Should_ReturnFalse_ForPublicKeyOfAnotherAlgorithm()
        {
            var signer = HssCase.Value;

            foreach (var (_, foreignKey) in PublicKeysByAlgorithm())
            {
                Assert.False(signer.Verify(Data, signer.Signature, foreignKey));
            }
        }

        // records current behaviour: null arguments are swallowed by the catch-all and reported as an invalid signature
        [Fact]
        public void HssSigner_Should_ReturnFalse_ForNullInput()
        {
            var signer = HssCase.Value;

            Assert.False(signer.Verify(Data, signer.Signature, null));
            Assert.False(signer.Verify(Data, null, signer.PublicKey));
            Assert.False(signer.Verify(null, signer.Signature, signer.PublicKey));
            Assert.False(signer.Verify(null, null, null));
        }

        [Fact]
        public void HssSigner_Should_ReturnFalse_ForLyingLevelCount()
        {
            // the first four bytes of the key are the number of levels, of the signature the number of signed public keys
            var signer = HssCase.Value;
            var hugeLevelKey = WithBigEndianInt32(signer.PublicKey, int.MaxValue);

            Assert.False(signer.Verify(Data, signer.Signature, WithBigEndianInt32(signer.PublicKey, 8)));
            Assert.False(signer.Verify(Data, signer.Signature, hugeLevelKey));
            Assert.False(signer.Verify(Data, WithBigEndianInt32(signer.Signature, int.MaxValue), signer.PublicKey));

            // the two counts agree with each other and both lie: must fail fast, without allocating per level
            Assert.False(signer.Verify(Data, WithBigEndianInt32(signer.Signature, int.MaxValue - 1), hugeLevelKey));
        }

        // ------------------------------------------------------------------
        // 2. key encapsulation
        // ------------------------------------------------------------------

        [Theory]
        [MemberData(nameof(Kems))]
        public void Kem_Should_ThrowArgumentException_ForCiphertextOfWrongLength(string name)
        {
            var kem = Kem(name);

            if (kem == null)
            {
                return; // platform without ML-KEM support
            }

            var privateKey = MlKem.Value.Private;
            var ciphertext = kem.Encapsulate(MlKem.Value.Public).Encapsulation;

            Assert.Equal(MlKem768CiphertextLength, ciphertext.Length);
            Assert.Throws<ArgumentException>(() => kem.Decapsulate(privateKey, []));
            Assert.Throws<ArgumentException>(() => kem.Decapsulate(privateKey, Append(ciphertext, 0x00)));
            Assert.Throws<ArgumentException>(() => kem.Decapsulate(privateKey, ciphertext.Concat(ciphertext).ToArray()));

            foreach (var length in SamplePrefixes(ciphertext))
            {
                Assert.Throws<ArgumentException>(() => kem.Decapsulate(privateKey, ciphertext[..length]));
            }
        }

        // implementations differ: Bouncy Castle reads a null ciphertext as an empty one
        [Fact]
        public void MlKemEncapsulation_Should_ThrowArgumentException_ForNullCiphertext()
        {
            Assert.Throws<ArgumentException>(() => new MlKemEncapsulation().Decapsulate(MlKem.Value.Private, null));
        }

        [Fact]
        public void MicrosoftMlKemEncapsulation_Should_ThrowArgumentNullException_ForNullCiphertext()
        {
            if (!MLKem.IsSupported)
            {
                return;
            }

            Assert.Throws<ArgumentNullException>(() => new MicrosoftMlKemEncapsulation().Decapsulate(MlKem.Value.Private, null));
        }

        /// <summary>
        /// Not a defect: FIPS 203 decapsulation never fails for a ciphertext of the right
        /// length. A wrong ciphertext yields a pseudo-random secret derived from the
        /// private key and the ciphertext (implicit rejection).
        /// </summary>
        [Theory]
        [MemberData(nameof(Kems))]
        public void Kem_Should_ReturnPseudoRandomSecret_ForWrongCiphertextOfRightLength(string name)
        {
            var kem = Kem(name);

            if (kem == null)
            {
                return;
            }

            var privateKey = MlKem.Value.Private;
            var genuine = kem.Encapsulate(MlKem.Value.Public);
            var random = RandomBytes(new Random(Seed), MlKem768CiphertextLength);
            var damaged = (byte[])genuine.Encapsulation.Clone();

            damaged[5] ^= 0x01;

            var fromRandom = kem.Decapsulate(privateKey, random);
            var fromDamaged = kem.Decapsulate(privateKey, damaged);
            var fromZero = kem.Decapsulate(privateKey, new byte[MlKem768CiphertextLength]);

            Assert.Equal(32, fromRandom.Length);
            Assert.Equal(32, fromDamaged.Length);
            Assert.Equal(32, fromZero.Length);
            Assert.NotEqual(genuine.SharedSecret, fromDamaged);
            Assert.NotEqual(genuine.SharedSecret, fromRandom);
            Assert.NotEqual(fromRandom, fromZero);
            Assert.NotEqual(new byte[32], fromRandom);

            // deterministic: the same wrong ciphertext gives the same secret again
            Assert.Equal(fromRandom, kem.Decapsulate(privateKey, random));
        }

        [Fact]
        public void Kems_Should_ReturnSameImplicitRejectionSecret_ForWrongCiphertext()
        {
            if (!MLKem.IsSupported)
            {
                return;
            }

            var random = RandomBytes(new Random(Seed), MlKem768CiphertextLength);

            Assert.Equal(
                new MlKemEncapsulation().Decapsulate(MlKem.Value.Private, random),
                new MicrosoftMlKemEncapsulation().Decapsulate(MlKem.Value.Private, random));
        }

        [Fact]
        public void MlKemEncapsulation_Should_ThrowArgumentException_ForMalformedPrivateKey()
        {
            var kem = new MlKemEncapsulation();
            var privateKey = MlKem.Value.Private.Content;
            var ciphertext = kem.Encapsulate(MlKem.Value.Public).Encapsulation;
            var random = new Random(Seed);

            Assert.Throws<ArgumentException>(() => kem.Decapsulate(PrivateKey([]), ciphertext));
            Assert.Throws<ArgumentException>(() => kem.Decapsulate(PrivateKey(Append(privateKey, 0x00)), ciphertext));
            Assert.Throws<ArgumentException>(() => kem.Decapsulate(PrivateKey(RandomBytes(random, 16)), ciphertext));
            Assert.Throws<ArgumentException>(() => kem.Decapsulate(PrivateKey(RandomBytes(random, privateKey.Length)), ciphertext));
            Assert.Throws<ArgumentException>(() => kem.Decapsulate(PrivateKey(MlKem.Value.Public.Content), ciphertext));

            foreach (var length in SamplePrefixes(privateKey))
            {
                Assert.Throws<ArgumentException>(() => kem.Decapsulate(PrivateKey(privateKey[..length]), ciphertext));
            }

            // one flipped bit anywhere in the key material: seed and expanded key no longer match
            foreach (var index in new[] { 30, 100, 1300, privateKey.Length - 1 })
            {
                Assert.Throws<ArgumentException>(() => kem.Decapsulate(PrivateKey(FlipBit(privateKey, index)), ciphertext));
            }

            // a key of another parameter set (ML-KEM-1024 key, ML-KEM-768 instance)
            var otherSet = new MlKemKeysGenerator(RecommendedSecureRandom.Instance, MLKemParameters.ml_kem_1024).GenerateKeyPair();

            Assert.Throws<ArgumentException>(() => kem.Decapsulate(otherSet.Private, ciphertext));
        }

        // implementations differ: MlKemEncapsulation throws ArgumentException for the same malformed keys
        [Fact]
        public void MicrosoftMlKemEncapsulation_Should_ThrowCryptographicException_ForMalformedPrivateKey()
        {
            if (!MLKem.IsSupported)
            {
                return;
            }

            var kem = new MicrosoftMlKemEncapsulation();
            var privateKey = MlKem.Value.Private.Content;
            var ciphertext = kem.Encapsulate(MlKem.Value.Public).Encapsulation;
            var random = new Random(Seed);

            ThrowsCryptographic(() => kem.Decapsulate(PrivateKey([]), ciphertext));
            ThrowsCryptographic(() => kem.Decapsulate(PrivateKey(Append(privateKey, 0x00)), ciphertext));
            ThrowsCryptographic(() => kem.Decapsulate(PrivateKey(RandomBytes(random, 16)), ciphertext));
            ThrowsCryptographic(() => kem.Decapsulate(PrivateKey(RandomBytes(random, privateKey.Length)), ciphertext));
            ThrowsCryptographic(() => kem.Decapsulate(PrivateKey(MlKem.Value.Public.Content), ciphertext));

            foreach (var length in SamplePrefixes(privateKey))
            {
                ThrowsCryptographic(() => kem.Decapsulate(PrivateKey(privateKey[..length]), ciphertext));
            }

            foreach (var index in new[] { 30, 100, 1300, privateKey.Length - 1 })
            {
                ThrowsCryptographic(() => kem.Decapsulate(PrivateKey(FlipBit(privateKey, index)), ciphertext));
            }

            // a private key of another algorithm is a CryptographicException too (InvalidCastException in MlKemEncapsulation)
            ThrowsCryptographic(() => kem.Decapsulate(PrivateKey(MlDsaCase.Value.PrivateKey), ciphertext));
            ThrowsCryptographic(() => kem.Decapsulate(Ec.Value.Private, ciphertext));
            ThrowsCryptographic(() => kem.Decapsulate(X25519.Value.Private, ciphertext));
        }

        // records current behaviour: the key of another parameter set is imported, the failure is only the ciphertext length
        [Fact]
        public void MicrosoftMlKemEncapsulation_Should_ThrowArgumentException_ForPrivateKeyOfAnotherParameterSet()
        {
            if (!MLKem.IsSupported)
            {
                return;
            }

            var kem = new MicrosoftMlKemEncapsulation();
            var ciphertext = kem.Encapsulate(MlKem.Value.Public).Encapsulation;
            var otherSet = new MlKemKeysGenerator(RecommendedSecureRandom.Instance, MLKemParameters.ml_kem_1024).GenerateKeyPair();

            Assert.Throws<ArgumentException>(() => kem.Decapsulate(otherSet.Private, ciphertext));
        }

        // records current behaviour: InvalidCastException - the key parses, then an unchecked cast to MLKemPrivateKeyParameters fails
        [Fact]
        public void MlKemEncapsulation_Should_ThrowInvalidCastException_ForPrivateKeyOfAnotherAlgorithm()
        {
            var kem = new MlKemEncapsulation();
            var ciphertext = kem.Encapsulate(MlKem.Value.Public).Encapsulation;

            Assert.Throws<InvalidCastException>(() => kem.Decapsulate(PrivateKey(MlDsaCase.Value.PrivateKey), ciphertext));
            Assert.Throws<InvalidCastException>(() => kem.Decapsulate(Ec.Value.Private, ciphertext));
            Assert.Throws<InvalidCastException>(() => kem.Decapsulate(X25519.Value.Private, ciphertext));
        }

        // records current behaviour: NullReferenceException for a null key object, in both implementations
        [Theory]
        [MemberData(nameof(Kems))]
        public void Kem_Should_ThrowNullReferenceException_ForNullKeyObject(string name)
        {
            var kem = Kem(name);

            if (kem == null)
            {
                return;
            }

            var ciphertext = kem.Encapsulate(MlKem.Value.Public).Encapsulation;

            Assert.Throws<NullReferenceException>(() => kem.Decapsulate((IAsymmetricPrivateKey)null, ciphertext));
            Assert.Throws<NullReferenceException>(() => kem.Encapsulate(null));
        }

        // records current behaviour: NullReferenceException for a key object without content (ArgumentNullException in the platform implementation)
        [Fact]
        public void MlKemEncapsulation_Should_ThrowNullReferenceException_ForKeyWithNullContent()
        {
            var kem = new MlKemEncapsulation();
            var ciphertext = kem.Encapsulate(MlKem.Value.Public).Encapsulation;

            Assert.Throws<NullReferenceException>(() => kem.Decapsulate(PrivateKey(null), ciphertext));
            Assert.Throws<NullReferenceException>(() => kem.Encapsulate(PublicKey(null)));
        }

        [Fact]
        public void MicrosoftMlKemEncapsulation_Should_ThrowArgumentNullException_ForKeyWithNullContent()
        {
            if (!MLKem.IsSupported)
            {
                return;
            }

            var kem = new MicrosoftMlKemEncapsulation();
            var ciphertext = kem.Encapsulate(MlKem.Value.Public).Encapsulation;

            Assert.Throws<ArgumentNullException>(() => kem.Decapsulate(PrivateKey(null), ciphertext));
            Assert.Throws<ArgumentNullException>(() => kem.Encapsulate(PublicKey(null)));
        }

        [Fact]
        public void MlKemEncapsulation_Should_ThrowArgumentException_ForMalformedPublicKey()
        {
            var kem = new MlKemEncapsulation();
            var publicKey = MlKem.Value.Public.Content;
            var random = new Random(Seed);

            Assert.Throws<ArgumentException>(() => kem.Encapsulate(PublicKey([])));
            Assert.Throws<ArgumentException>(() => kem.Encapsulate(PublicKey(Append(publicKey, 0x00))));
            Assert.Throws<ArgumentException>(() => kem.Encapsulate(PublicKey(RandomBytes(random, 16))));
            Assert.Throws<ArgumentException>(() => kem.Encapsulate(PublicKey(RandomBytes(random, publicKey.Length))));
            Assert.Throws<ArgumentException>(() => kem.Encapsulate(PublicKey(MlKem.Value.Private.Content)));

            foreach (var length in SamplePrefixes(publicKey))
            {
                Assert.Throws<ArgumentException>(() => kem.Encapsulate(PublicKey(publicKey[..length])));
            }

            // FIPS 203 section 7.2 modulus check: a coefficient that is not reduced mod q
            Assert.Throws<ArgumentException>(() => kem.Encapsulate(PublicKey(WithUnreducedCoefficient(publicKey))));

            // keys of another parameter set, weaker and stronger
            foreach (var parameters in new[] { MLKemParameters.ml_kem_512, MLKemParameters.ml_kem_1024 })
            {
                var otherSet = new MlKemKeysGenerator(RecommendedSecureRandom.Instance, parameters).GenerateKeyPair();

                Assert.Throws<ArgumentException>(() => kem.Encapsulate(otherSet.Public));
            }
        }

        // records current behaviour: InvalidCastException - the key parses, then an unchecked cast to MLKemPublicKeyParameters fails
        [Fact]
        public void MlKemEncapsulation_Should_ThrowInvalidCastException_ForPublicKeyOfAnotherAlgorithm()
        {
            var kem = new MlKemEncapsulation();

            Assert.Throws<InvalidCastException>(() => kem.Encapsulate(PublicKey(MlDsaCase.Value.PublicKey)));
            Assert.Throws<InvalidCastException>(() => kem.Encapsulate(Ec.Value.Public));
            Assert.Throws<InvalidCastException>(() => kem.Encapsulate(X25519.Value.Public));
        }

        // implementations differ: MlKemEncapsulation throws ArgumentException or InvalidCastException for the same keys
        [Fact]
        public void MicrosoftMlKemEncapsulation_Should_ThrowCryptographicException_ForMalformedPublicKey()
        {
            if (!MLKem.IsSupported)
            {
                return;
            }

            var kem = new MicrosoftMlKemEncapsulation();
            var publicKey = MlKem.Value.Public.Content;
            var random = new Random(Seed);

            ThrowsCryptographic(() => kem.Encapsulate(PublicKey([])));
            ThrowsCryptographic(() => kem.Encapsulate(PublicKey(Append(publicKey, 0x00))));
            ThrowsCryptographic(() => kem.Encapsulate(PublicKey(RandomBytes(random, 16))));
            ThrowsCryptographic(() => kem.Encapsulate(PublicKey(RandomBytes(random, publicKey.Length))));
            ThrowsCryptographic(() => kem.Encapsulate(PublicKey(MlKem.Value.Private.Content)));

            foreach (var length in SamplePrefixes(publicKey))
            {
                ThrowsCryptographic(() => kem.Encapsulate(PublicKey(publicKey[..length])));
            }

            ThrowsCryptographic(() => kem.Encapsulate(PublicKey(WithUnreducedCoefficient(publicKey))));
            ThrowsCryptographic(() => kem.Encapsulate(PublicKey(MlDsaCase.Value.PublicKey)));
            ThrowsCryptographic(() => kem.Encapsulate(Ec.Value.Public));
            ThrowsCryptographic(() => kem.Encapsulate(X25519.Value.Public));
        }

        // records current behaviour: no parameter set is enforced, so a weaker ML-KEM-512 key is accepted (MlKemEncapsulation refuses it)
        [Theory]
        [InlineData(512, 768)]
        [InlineData(1024, 1568)]
        public void MicrosoftMlKemEncapsulation_Should_Encapsulate_ForKeyOfAnotherParameterSet(int parameterSet, int ciphertextLength)
        {
            if (!MLKem.IsSupported)
            {
                return;
            }

            var parameters = parameterSet == 512 ? MLKemParameters.ml_kem_512 : MLKemParameters.ml_kem_1024;
            var otherSet = new MlKemKeysGenerator(RecommendedSecureRandom.Instance, parameters).GenerateKeyPair();
            var kem = new MicrosoftMlKemEncapsulation();

            var result = kem.Encapsulate(otherSet.Public);

            Assert.Equal(ciphertextLength, result.Encapsulation.Length);
            Assert.Equal(result.SharedSecret, kem.Decapsulate(otherSet.Private, result.Encapsulation));
        }

        // ------------------------------------------------------------------
        // 3. classical key agreement: EC (P-256 recipient key)
        // ------------------------------------------------------------------

        [Fact]
        public void HybridKeyAgreement_Should_ReturnSenderSecret_ForUntouchedEphemeralKey()
        {
            // the baseline for everything below, for both key types
            Assert.Equal(EcEphemeral.Value.SharedSecret, HybridKeyAgreement.Agree(Ec.Value.Private.Content, EcEphemeral.Value.EphemeralPublicKey));
            Assert.Equal(X25519Ephemeral.Value.SharedSecret, HybridKeyAgreement.Agree(X25519.Value.Private.Content, X25519Ephemeral.Value.EphemeralPublicKey));
        }

        // The recipient side takes the ephemeral key out of a ciphertext: whatever is wrong with it is a
        // CryptographicException. The sender side and the recipient's own private key are the caller's input and
        // keep the exception types of Bouncy Castle - the "ForRecipient..." and "ForOwn..." tests pin those.

        [Fact]
        public void HybridKeyAgreement_Should_ThrowCryptographicException_ForMalformedDerEphemeralKey()
        {
            var privateKey = Ec.Value.Private.Content;
            var ephemeral = EcEphemeral.Value.EphemeralPublicKey;
            var random = new Random(Seed);

            Assert.Throws<InvalidCiphertextException>(() => HybridKeyAgreement.Agree(privateKey, Array.Empty<byte>()));
            Assert.Throws<InvalidCiphertextException>(() => HybridKeyAgreement.Agree(privateKey, Append(ephemeral, 0x00)));
            Assert.Throws<InvalidCiphertextException>(() => HybridKeyAgreement.Agree(privateKey, Ec.Value.Private.Content));

            foreach (var length in AllPrefixes(ephemeral))
            {
                Assert.Throws<InvalidCiphertextException>(() => HybridKeyAgreement.Agree(privateKey, ephemeral[..length]));
            }

            foreach (var length in RandomKeyLengths(random, ephemeral.Length))
            {
                var key = RandomBytes(random, length);

                Assert.Throws<InvalidCiphertextException>(() => HybridKeyAgreement.Agree(privateKey, key));
            }
        }

        [Fact]
        public void HybridKeyAgreement_Should_ThrowCryptographicException_ForNullEphemeralKey()
        {
            Assert.Throws<InvalidCiphertextException>(() => HybridKeyAgreement.Agree(Ec.Value.Private.Content, (byte[])null));
            Assert.Throws<InvalidCiphertextException>(() => HybridKeyAgreement.Agree(X25519.Value.Private.Content, (byte[])null));
        }

        // records current behaviour: NullReferenceException from PrivateKeyFactory.CreateKey(null) / PublicKeyFactory.CreateKey(null) for the caller's own key
        [Fact]
        public void HybridKeyAgreement_Should_ThrowNullReferenceException_ForNullOwnKey()
        {
            Assert.Throws<NullReferenceException>(() => HybridKeyAgreement.Agree(null, EcEphemeral.Value.EphemeralPublicKey));
            Assert.Throws<NullReferenceException>(() => HybridKeyAgreement.Agree(null, RecommendedSecureRandom.Instance));
        }

        /// <summary>
        /// No secret is returned for any point that is not a valid P-256 point:
        /// Bouncy Castle validates the point while it decodes the key.
        /// </summary>
        [Theory]
        [InlineData("YBitFlipped")]
        [InlineData("XOneYOne")]
        [InlineData("ZeroZero")]
        [InlineData("CoordinatesAboveFieldPrime")]
        [InlineData("PointOfSecp256k1LabelledP256")]
        [InlineData("CompressedWithoutSquareRoot")]
        [InlineData("PointAtInfinity")]
        public void HybridKeyAgreement_Should_ThrowCryptographicException_ForEphemeralPointNotOnCurve(string kind)
        {
            var hostile = HostileEcKey(kind);

            ThrowsCryptographic(() => HybridKeyAgreement.Agree(Ec.Value.Private.Content, hostile));
        }

        /// <summary>
        /// The sender side validates the recipient key the same way; that key is the caller's own input,
        /// so the exception of Bouncy Castle is not translated.
        /// </summary>
        [Theory]
        [InlineData("YBitFlipped")]
        [InlineData("XOneYOne")]
        [InlineData("ZeroZero")]
        [InlineData("CoordinatesAboveFieldPrime")]
        [InlineData("PointOfSecp256k1LabelledP256")]
        [InlineData("CompressedWithoutSquareRoot")]
        [InlineData("PointAtInfinity")]
        public void HybridKeyAgreement_Should_ThrowArgumentException_ForRecipientPointNotOnCurve(string kind)
        {
            var hostile = HostileEcKey(kind);

            Assert.Throws<ArgumentException>(() => HybridKeyAgreement.Agree(hostile, RecommendedSecureRandom.Instance));
        }

        [Fact]
        public void HybridKeyAgreement_Should_ThrowCryptographicException_ForEmptyEphemeralPoint()
        {
            ThrowsCryptographic(() => HybridKeyAgreement.Agree(Ec.Value.Private.Content, HostileEcKey("EmptyPoint")));
        }

        // records current behaviour: on the sender side, IndexOutOfRangeException from Bouncy Castle for a recipient key whose point is zero bytes long
        [Fact]
        public void HybridKeyAgreement_Should_ThrowIndexOutOfRangeException_ForEmptyRecipientPoint()
        {
            Assert.Throws<IndexOutOfRangeException>(() => HybridKeyAgreement.Agree(HostileEcKey("EmptyPoint"), RecommendedSecureRandom.Instance));
        }

        [Theory]
        [InlineData("P-384")]
        [InlineData("secp256k1")]
        public void HybridKeyAgreement_Should_ThrowCryptographicException_ForEphemeralKeyOnAnotherCurve(string curve)
        {
            // a valid key, but on a different curve than the recipient's P-256 private key
            var foreign = GenerateEcPublicKey(curve);

            ThrowsCryptographic(() => HybridKeyAgreement.Agree(Ec.Value.Private.Content, foreign));
        }

        /// <summary>
        /// Keys that are well-formed on the outside and broken inside. Each one leaves Bouncy Castle as another
        /// exception type (IOException, InvalidCastException, NullReferenceException, ArgumentException); the
        /// recipient side reports all of them as CryptographicException. The nested one is 100 000 levels deep and
        /// must come back as an error, not as a stack overflow.
        /// </summary>
        [Theory]
        [InlineData("RsaKeyWithTruncatedInnerStructure")]
        [InlineData("RsaKeyWithEmptyInnerStructure")]
        [InlineData("RsaKeyWithDeeplyNestedInnerStructure")]
        [InlineData("DsaKeyWithOctetStringInPlaceOfInteger")]
        [InlineData("EcKeyWithoutParameters")]
        [InlineData("EcKeyWithDeeplyNestedParameters")]
        [InlineData("X25519KeyWithUnusedBitsInBitString")]
        public void HybridKeyAgreement_Should_ThrowCryptographicException_ForEphemeralKeyBrokenInside(string kind)
        {
            var hostile = KeyBrokenInside(kind);

            ThrowsCryptographic(() => HybridKeyAgreement.Agree(Ec.Value.Private.Content, hostile));
            ThrowsCryptographic(() => HybridKeyAgreement.Agree(X25519.Value.Private.Content, hostile));
            ThrowsCryptographic(() => DecryptHybrid(classicalEncapsulation: hostile));
            ThrowsCryptographic(() => DecryptEnvelope("ClassicalEncapsulation", hostile));
        }

        // Bouncy Castle's own SecurityUtilityException for an algorithm it does not know is translated too
        [Fact]
        public void HybridKeyAgreement_Should_ThrowCryptographicException_ForEphemeralKeyOfUnknownAlgorithm()
        {
            var hostile = new SubjectPublicKeyInfo(new AlgorithmIdentifier(new DerObjectIdentifier("1.2.3.4")), new byte[32]).GetDerEncoded();

            ThrowsCryptographic(() => HybridKeyAgreement.Agree(Ec.Value.Private.Content, hostile));
            ThrowsCryptographic(() => HybridKeyAgreement.Agree(X25519.Value.Private.Content, hostile));
            ThrowsCryptographic(() => DecryptHybrid(classicalEncapsulation: hostile));
            ThrowsCryptographic(() => DecryptEnvelope("ClassicalEncapsulation", hostile));
        }

        // an EC key whose curve is NULL ("implicitlyCA") is a NotImplementedException inside Bouncy Castle; translated too
        [Fact]
        public void HybridKeyAgreement_Should_ThrowCryptographicException_ForEphemeralEcKeyWithImplicitCurve()
        {
            var point = SubjectPublicKeyInfo.GetInstance(EcEphemeral.Value.EphemeralPublicKey).PublicKey.GetBytes();
            var hostile = new SubjectPublicKeyInfo(new AlgorithmIdentifier(X9ObjectIdentifiers.IdECPublicKey, DerNull.Instance), point).GetDerEncoded();

            ThrowsCryptographic(() => HybridKeyAgreement.Agree(Ec.Value.Private.Content, hostile));
            ThrowsCryptographic(() => HybridKeyAgreement.Agree(X25519.Value.Private.Content, hostile));
            ThrowsCryptographic(() => DecryptHybrid(classicalEncapsulation: hostile));
            ThrowsCryptographic(() => DecryptEnvelope("ClassicalEncapsulation", hostile));
        }

        // records current behaviour: the sender takes the curve from the recipient key, whatever curve that is
        [Theory]
        [InlineData("P-384", 48)]
        [InlineData("secp256k1", 32)]
        public void HybridKeyAgreement_Should_ReturnSecret_ForRecipientKeyOnAnyNamedCurve(string curve, int secretLength)
        {
            var (secret, ephemeral) = HybridKeyAgreement.Agree(GenerateEcPublicKey(curve), RecommendedSecureRandom.Instance);

            Assert.Equal(secretLength, secret.Length);
            Assert.NotEmpty(ephemeral);
        }

        [Fact]
        public void HybridKeyAgreement_Should_ThrowCryptographicException_ForEphemeralKeyOfAnotherType()
        {
            var ecPrivate = Ec.Value.Private.Content;
            var x25519Private = X25519.Value.Private.Content;

            ThrowsCryptographic(() => HybridKeyAgreement.Agree(ecPrivate, X25519.Value.Public.Content));
            ThrowsCryptographic(() => HybridKeyAgreement.Agree(ecPrivate, EdCase.Value.PublicKey));
            ThrowsCryptographic(() => HybridKeyAgreement.Agree(ecPrivate, MlKem.Value.Public.Content));
            ThrowsCryptographic(() => HybridKeyAgreement.Agree(x25519Private, Ec.Value.Public.Content));
            ThrowsCryptographic(() => HybridKeyAgreement.Agree(x25519Private, EdCase.Value.PublicKey));
        }

        [Fact]
        public void HybridKeyAgreement_Should_ThrowNotSupportedException_ForOwnKeyOfAnotherType()
        {
            // recipient side: the caller's own private key is not an EC or X25519 key - with a good and with a bad ephemeral key
            Assert.Throws<UnsupportedAlgorithmException>(() => HybridKeyAgreement.Agree(MlKem.Value.Private.Content, Ec.Value.Public.Content));
            Assert.Throws<UnsupportedAlgorithmException>(() => HybridKeyAgreement.Agree(MlKem.Value.Private.Content, Array.Empty<byte>()));
            Assert.Throws<UnsupportedAlgorithmException>(() => HybridKeyAgreement.Agree(EdCase.Value.PrivateKey, Ec.Value.Public.Content));

            // sender side
            Assert.Throws<UnsupportedAlgorithmException>(() => HybridKeyAgreement.Agree(EdCase.Value.PublicKey, RecommendedSecureRandom.Instance));
            Assert.Throws<UnsupportedAlgorithmException>(() => HybridKeyAgreement.Agree(MlKem.Value.Public.Content, RecommendedSecureRandom.Instance));
        }

        /// <summary>
        /// The same point in another encoding (compressed, hybrid, explicit curve
        /// parameters, indefinite-length BER) and the negated point -Q (ECDH uses only
        /// the x coordinate) all give the SAME secret. Each is a valid point, so this is
        /// not an invalid-point finding. It is the reason why the derived key is bound to
        /// the encapsulation bytes - see the two Decrypt tests "AReencodedEphemeralKey".
        /// </summary>
        [Theory]
        [InlineData("Compressed")]
        [InlineData("Hybrid")]
        [InlineData("ExplicitParameters")]
        [InlineData("IndefiniteLengthBer")]
        [InlineData("Negated")]
        public void HybridKeyAgreement_Should_ReturnSameSecret_ForReencodedEphemeralKey(string encoding)
        {
            var original = EcEphemeral.Value.EphemeralPublicKey;
            var reencoded = ReencodeEcKey(original, encoding);

            Assert.NotEqual(original, reencoded);
            Assert.Equal(EcEphemeral.Value.SharedSecret, HybridKeyAgreement.Agree(Ec.Value.Private.Content, reencoded));
        }

        // ------------------------------------------------------------------
        // 3. classical key agreement: X25519
        // ------------------------------------------------------------------

        /// <summary>
        /// The seven low-order u coordinates (RFC 7748 section 6.1 says the all-zero
        /// output MAY be checked; Bouncy Castle does check it). No secret is returned.
        /// </summary>
        [Theory]
        [InlineData("0000000000000000000000000000000000000000000000000000000000000000")] // 0, order 4
        [InlineData("0100000000000000000000000000000000000000000000000000000000000000")] // 1, order 1
        [InlineData("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800")] // order 8
        [InlineData("5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157")] // order 8
        [InlineData("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f")] // p - 1, order 2
        [InlineData("edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f")] // p, non-canonical 0
        [InlineData("eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f")] // p + 1, non-canonical 1
        public void HybridKeyAgreement_Should_ThrowCryptographicException_ForLowOrderX25519EphemeralPoint(string pointHex)
        {
            var hostile = ReplaceTail(X25519.Value.Public.Content, Convert.FromHexString(pointHex));

            ThrowsCryptographic(() => HybridKeyAgreement.Agree(X25519.Value.Private.Content, hostile));
        }

        /// <summary>
        /// The sender side refuses a low-order recipient key as well; that key is the caller's own input,
        /// so the exception of Bouncy Castle is not translated.
        /// </summary>
        [Theory]
        [InlineData("0000000000000000000000000000000000000000000000000000000000000000")] // 0, order 4
        [InlineData("0100000000000000000000000000000000000000000000000000000000000000")] // 1, order 1
        [InlineData("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800")] // order 8
        [InlineData("5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157")] // order 8
        [InlineData("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f")] // p - 1, order 2
        [InlineData("edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f")] // p, non-canonical 0
        [InlineData("eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f")] // p + 1, non-canonical 1
        public void HybridKeyAgreement_Should_ThrowInvalidOperationException_ForLowOrderX25519RecipientPoint(string pointHex)
        {
            var hostile = ReplaceTail(X25519.Value.Public.Content, Convert.FromHexString(pointHex));

            Assert.Throws<InvalidOperationException>(() => HybridKeyAgreement.Agree(hostile, RecommendedSecureRandom.Instance));
        }

        [Fact]
        public void HybridKeyAgreement_Should_ThrowCryptographicException_ForMalformedX25519EphemeralKey()
        {
            var privateKey = X25519.Value.Private.Content;
            var ephemeral = X25519Ephemeral.Value.EphemeralPublicKey;
            var algorithm = SubjectPublicKeyInfo.GetInstance(ephemeral).Algorithm;

            ThrowsCryptographic(() => HybridKeyAgreement.Agree(privateKey, Array.Empty<byte>()));
            ThrowsCryptographic(() => HybridKeyAgreement.Agree(privateKey, Append(ephemeral, 0x00)));
            ThrowsCryptographic(() => HybridKeyAgreement.Agree(privateKey, new SubjectPublicKeyInfo(algorithm, new byte[31]).GetDerEncoded()));
            ThrowsCryptographic(() => HybridKeyAgreement.Agree(privateKey, new SubjectPublicKeyInfo(algorithm, new byte[33]).GetDerEncoded()));

            foreach (var length in AllPrefixes(ephemeral))
            {
                ThrowsCryptographic(() => HybridKeyAgreement.Agree(privateKey, ephemeral[..length]));
            }
        }

        // the top bit of the u coordinate is ignored (RFC 7748 section 5), so two encodings give one secret;
        // the binding of the derived key to the encapsulation bytes is what tells them apart
        [Fact]
        public void HybridKeyAgreement_Should_ReturnSameSecret_ForX25519KeyWithTopBitSet()
        {
            var original = X25519Ephemeral.Value.EphemeralPublicKey;
            var reencoded = FlipX25519TopBit(original);

            Assert.NotEqual(original, reencoded);
            Assert.Equal(X25519Ephemeral.Value.SharedSecret, HybridKeyAgreement.Agree(X25519.Value.Private.Content, reencoded));
        }

        // ------------------------------------------------------------------
        // 3. classical key agreement, through the two public Decrypt methods
        // ------------------------------------------------------------------

        [Theory]
        [InlineData("YBitFlipped")]
        [InlineData("XOneYOne")]
        [InlineData("ZeroZero")]
        [InlineData("CoordinatesAboveFieldPrime")]
        [InlineData("PointOfSecp256k1LabelledP256")]
        [InlineData("CompressedWithoutSquareRoot")]
        [InlineData("PointAtInfinity")]
        public void Decrypt_Should_ThrowCryptographicException_ForEphemeralPointNotOnCurve(string kind)
        {
            var hostile = HostileEcKey(kind);

            ThrowsCryptographic(() => DecryptHybrid(classicalEncapsulation: hostile));
            ThrowsCryptographic(() => DecryptEnvelope("ClassicalEncapsulation", hostile));
        }

        [Fact]
        public void Decrypt_Should_ThrowCryptographicException_ForEmptyEphemeralPoint()
        {
            var hostile = HostileEcKey("EmptyPoint");

            ThrowsCryptographic(() => DecryptHybrid(classicalEncapsulation: hostile));
            ThrowsCryptographic(() => DecryptEnvelope("ClassicalEncapsulation", hostile));
        }

        [Theory]
        [InlineData("P-384")]
        [InlineData("secp256k1")]
        public void Decrypt_Should_ThrowCryptographicException_ForEphemeralKeyOnAnotherCurve(string curve)
        {
            var foreign = GenerateEcPublicKey(curve);

            ThrowsCryptographic(() => DecryptHybrid(classicalEncapsulation: foreign));
            ThrowsCryptographic(() => DecryptEnvelope("ClassicalEncapsulation", foreign));
        }

        // both implementations go through HybridKeyAgreement.Agree, so they report the same type
        [Fact]
        public void Decrypt_Should_ThrowCryptographicException_ForEphemeralKeyOfAnotherType()
        {
            foreach (var foreign in new[] { X25519.Value.Public.Content, EdCase.Value.PublicKey, MlKem.Value.Public.Content })
            {
                ThrowsCryptographic(() => DecryptHybrid(classicalEncapsulation: foreign));
                ThrowsCryptographic(() => DecryptEnvelope("ClassicalEncapsulation", foreign));
            }
        }

        [Fact]
        public void HybridDecryptor_Should_ThrowCryptographicException_ForLowOrderX25519EphemeralKey()
        {
            var good = X25519Hybrid.Value;
            var decryptor = new HybridDecryptor();

            foreach (var pointHex in new[]
                     {
                         "0000000000000000000000000000000000000000000000000000000000000000",
                         "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
                     })
            {
                var hostile = new HybridCiphertext
                {
                    ClassicalEncapsulation = ReplaceTail(good.ClassicalEncapsulation, Convert.FromHexString(pointHex)),
                    PqcEncapsulation = good.PqcEncapsulation,
                    Ciphertext = good.Ciphertext,
                    Nonce = good.Nonce,
                };

                ThrowsCryptographic(() => decryptor.Decrypt(hostile, X25519.Value.Private, MlKem.Value.Private));
            }
        }

        /// <summary>
        /// The re-encoded key agrees on the same secret (see
        /// <see cref="HybridKeyAgreement_Should_ReturnSameSecret_ForReencodedEphemeralKey"/>), but the derived key is
        /// bound to the bytes of the encapsulation, so the tag check fails. The decryptor is the default one, which
        /// also tries the derivation of earlier versions: that attempt must not open the modified ciphertext either.
        /// <see cref="HybridKeyBindingTests"/> has the same cases for the strict mode.
        /// </summary>
        [Theory]
        [InlineData("Compressed")]
        [InlineData("Hybrid")]
        [InlineData("ExplicitParameters")]
        [InlineData("IndefiniteLengthBer")]
        [InlineData("Negated")]
        public void HybridDecryptor_Should_Reject_AReencodedEphemeralKey(string encoding)
        {
            var reencoded = ReencodeEcKey(EcHybrid.Value.ClassicalEncapsulation, encoding);

            Assert.NotEqual(EcHybrid.Value.ClassicalEncapsulation, reencoded);
            Assert.Throws<AuthenticationTagMismatchException>(() => DecryptHybrid(classicalEncapsulation: reencoded));
        }

        // the envelope binds its key wrapping key the same way
        [Theory]
        [InlineData("Compressed")]
        [InlineData("Hybrid")]
        [InlineData("ExplicitParameters")]
        [InlineData("IndefiniteLengthBer")]
        [InlineData("Negated")]
        public void PqcEnvelopedCryptoService_Should_Reject_AReencodedEphemeralKey(string encoding)
        {
            var reencoded = ReencodeEcKey(Enveloped.Value.ClassicalEncapsulation, encoding);

            Assert.NotEqual(Enveloped.Value.ClassicalEncapsulation, reencoded);
            Assert.Throws<AuthenticationTagMismatchException>(() => DecryptEnvelope("ClassicalEncapsulation", reencoded));
        }

        // one flipped bit in the X25519 ephemeral key leaves the secret as it was; the binding notices it
        [Fact]
        public void HybridDecryptor_Should_Reject_AnX25519EphemeralKeyWithTopBitFlipped()
        {
            var good = X25519Hybrid.Value;
            var modified = new HybridCiphertext
            {
                ClassicalEncapsulation = FlipX25519TopBit(good.ClassicalEncapsulation),
                PqcEncapsulation = good.PqcEncapsulation,
                Ciphertext = good.Ciphertext,
                Nonce = good.Nonce,
            };

            Assert.Equal(Plaintext, new HybridDecryptor().Decrypt(good, X25519.Value.Private, MlKem.Value.Private));
            Assert.Throws<AuthenticationTagMismatchException>(() => new HybridDecryptor().Decrypt(modified, X25519.Value.Private, MlKem.Value.Private));
        }

        // ------------------------------------------------------------------
        // 4. HybridDecryptor.Decrypt: null, empty and wrong-length fields
        // ------------------------------------------------------------------

        [Fact]
        public void HybridDecryptor_Should_Decrypt_ForUntouchedCiphertext()
        {
            Assert.Equal(Plaintext, DecryptHybrid());
        }

        // until 11.2.0: NullReferenceException
        [Fact]
        public void HybridDecryptor_Should_ThrowArgumentNullException_ForNullArgument()
        {
            var decryptor = new HybridDecryptor();
            var good = EcHybrid.Value;

            Assert.Throws<ArgumentNullException>(() => decryptor.Decrypt(null, Ec.Value.Private, MlKem.Value.Private));
            Assert.Throws<ArgumentNullException>(() => decryptor.Decrypt(good, null, MlKem.Value.Private));
            Assert.Throws<ArgumentNullException>(() => decryptor.Decrypt(good, Ec.Value.Private, null));
        }

        [Fact]
        public void HybridDecryptor_Should_ThrowCryptographicException_ForNullEmptyOrTruncatedClassicalEncapsulation()
        {
            var classical = EcHybrid.Value.ClassicalEncapsulation;

            ThrowsCryptographic(() => DecryptHybrid(nullField: "ClassicalEncapsulation"));
            ThrowsCryptographic(() => DecryptHybrid(classicalEncapsulation: []));
            ThrowsCryptographic(() => DecryptHybrid(classicalEncapsulation: classical[..^1]));
            ThrowsCryptographic(() => DecryptHybrid(classicalEncapsulation: Append(classical, 0x00)));
        }

        // A missing payload is a CryptographicException, as a payload that is shorter than its tag (until 11.2.0:
        // NullReferenceException). The two other fields keep the ArgumentException of a wrong length.
        [Fact]
        public void HybridDecryptor_Should_ThrowDifferentExceptions_ForNullFieldOtherThanClassicalEncapsulation()
        {
            Assert.Throws<ArgumentException>(() => DecryptHybrid(nullField: "PqcEncapsulation"));
            ThrowsCryptographic(() => DecryptHybrid(nullField: "Ciphertext"));
            Assert.Throws<ArgumentException>(() => DecryptHybrid(nullField: "Nonce"));
        }

        [Fact]
        public void HybridDecryptor_Should_ThrowArgumentException_ForEmptyOrWrongLengthPqcEncapsulation()
        {
            var pqc = EcHybrid.Value.PqcEncapsulation;

            Assert.Throws<ArgumentException>(() => DecryptHybrid(pqcEncapsulation: []));
            Assert.Throws<ArgumentException>(() => DecryptHybrid(pqcEncapsulation: pqc[..^1]));
            Assert.Throws<ArgumentException>(() => DecryptHybrid(pqcEncapsulation: Append(pqc, 0x00)));
        }

        [Fact]
        public void HybridDecryptor_Should_ThrowAuthenticationTagMismatchException_ForRandomPqcEncapsulation()
        {
            // implicit rejection gives a wrong secret; the failure surfaces only at the AEAD tag
            var random = RandomBytes(new Random(Seed), MlKem768CiphertextLength);

            Assert.Throws<AuthenticationTagMismatchException>(() => DecryptHybrid(pqcEncapsulation: random));
        }

        [Theory]
        [InlineData(0)]
        [InlineData(1)]
        [InlineData(15)]
        public void HybridDecryptor_Should_ThrowCryptographicException_ForCiphertextShorterThanTag(int length)
        {
            ThrowsCryptographic(() => DecryptHybrid(ciphertext: new byte[length]));
        }

        [Fact]
        public void HybridDecryptor_Should_ThrowAuthenticationTagMismatchException_ForWrongLengthCiphertext()
        {
            var ciphertext = EcHybrid.Value.Ciphertext;

            Assert.Throws<AuthenticationTagMismatchException>(() => DecryptHybrid(ciphertext: new byte[16]));
            Assert.Throws<AuthenticationTagMismatchException>(() => DecryptHybrid(ciphertext: ciphertext[..^1]));
            Assert.Throws<AuthenticationTagMismatchException>(() => DecryptHybrid(ciphertext: Append(ciphertext, 0x00)));
            Assert.Throws<AuthenticationTagMismatchException>(() => DecryptHybrid(ciphertext: ciphertext[^16..]));
        }

        [Theory]
        [InlineData(0)]
        [InlineData(1)]
        [InlineData(11)]
        [InlineData(13)]
        public void HybridDecryptor_Should_ThrowArgumentException_ForWrongLengthNonce(int length)
        {
            Assert.Throws<ArgumentException>(() => DecryptHybrid(nonce: new byte[length]));
        }

        [Fact]
        public void HybridDecryptor_Should_ThrowAuthenticationTagMismatchException_ForWrongNonceOfRightLength()
        {
            Assert.Throws<AuthenticationTagMismatchException>(() => DecryptHybrid(nonce: new byte[12]));
        }

        [Fact]
        public void HybridDecryptor_Should_ThrowDifferentExceptions_ForSwappedPrivateKeys()
        {
            var decryptor = new HybridDecryptor();
            var good = EcHybrid.Value;

            // the PQC key in the classical position is refused by the library, with its own message
            Assert.Throws<UnsupportedAlgorithmException>(() => decryptor.Decrypt(good, MlKem.Value.Private, MlKem.Value.Private));

            // records current behaviour: the classical key in the PQC position is an InvalidCastException
            Assert.Throws<InvalidCastException>(() => decryptor.Decrypt(good, Ec.Value.Private, Ec.Value.Private));
        }

        // ------------------------------------------------------------------
        // 4. PqcEnvelopedCryptoService.Decrypt: null, empty and wrong-length fields
        // ------------------------------------------------------------------

        [Fact]
        public void PqcEnvelopedCryptoService_Should_Decrypt_ForUntouchedEnvelope()
        {
            Assert.Equal(Plaintext, Envelope.Value.Decrypt(Enveloped.Value));
        }

        // until 11.2.0: NullReferenceException
        [Fact]
        public void PqcEnvelopedCryptoService_Should_ThrowArgumentNullException_ForNullEnvelope()
        {
            Assert.Throws<ArgumentNullException>(() => Envelope.Value.Decrypt(null));
        }

        // an envelope with no field set: the missing data is the first thing that is noticed
        [Fact]
        public void PqcEnvelopedCryptoService_Should_ThrowCryptographicException_ForBlankEnvelope()
        {
            ThrowsCryptographic(() => Envelope.Value.Decrypt(new PqcEnvelopedEncryptedData()));
        }

        /// <summary>
        /// One row per field and damage. Whatever is wrong with the ephemeral key
        /// (<c>ClassicalEncapsulation</c>) is a CryptographicException. For the other fields
        /// the exception type depends on which layer meets the field first: Bouncy Castle
        /// (ArgumentException), the library (a missing wrapped key is refused with the wrong
        /// lengths, missing data with CryptographicException; until 11.2.0 both were a
        /// NullReferenceException) or <c>AesGcm</c> (argument errors for sizes,
        /// AuthenticationTagMismatchException for content).
        /// </summary>
        public static TheoryData<string, string, Type> EnvelopeFieldCases()
        {
            var data = new TheoryData<string, string, Type>();

            void Add(string field, Type forNull, Type forEmpty, Type forShorter, Type forLonger, Type forRandom)
            {
                data.Add(field, "Null", forNull);
                data.Add(field, "Empty", forEmpty);
                data.Add(field, "OneByteShorter", forShorter);
                data.Add(field, "OneByteLonger", forLonger);
                data.Add(field, "RandomOfSameLength", forRandom);
            }

            var argument = typeof(ArgumentException);
            var argumentNull = typeof(ArgumentNullException);
            var tagMismatch = typeof(AuthenticationTagMismatchException);

            // the base type: matched with ThrowsCryptographic, which also refuses a tag mismatch
            var cryptographic = typeof(CryptographicException);

            Add("Encapsulation", argument, argument, argument, argument, tagMismatch);
            Add("ClassicalEncapsulation", cryptographic, cryptographic, cryptographic, cryptographic, cryptographic);
            Add("WrappedDek", tagMismatch, tagMismatch, tagMismatch, tagMismatch, tagMismatch);
            Add("KekNonce", argumentNull, argument, argument, argument, tagMismatch);
            Add("KekTag", argumentNull, argument, argument, argument, tagMismatch);
            Add("DataNonce", argumentNull, argument, argument, argument, tagMismatch);
            Add("DataTag", argumentNull, argument, argument, argument, tagMismatch);
            Add("Encrypted", cryptographic, tagMismatch, tagMismatch, tagMismatch, tagMismatch);
            Add("Aad", tagMismatch, tagMismatch, tagMismatch, tagMismatch, tagMismatch);

            return data;
        }

        [Theory]
        [MemberData(nameof(EnvelopeFieldCases))]
        public void PqcEnvelopedCryptoService_Should_ThrowPinnedException_ForDamagedField(string field, string damage, Type expected)
        {
            var original = GetField(Enveloped.Value, field);
            var damaged = damage switch
            {
                "Null" => null,
                "Empty" => [],
                "OneByteShorter" => original[..^1],
                "OneByteLonger" => Append(original, 0x00),
                "RandomOfSameLength" => RandomBytes(new Random(Seed), original.Length),
                _ => throw new ArgumentOutOfRangeException(nameof(damage), damage, null)
            };

            if (expected == typeof(CryptographicException))
            {
                ThrowsCryptographic(() => DecryptEnvelope(field, damaged));
            }
            else
            {
                Assert.Throws(expected, () => DecryptEnvelope(field, damaged));
            }
        }

        [Theory]
        [InlineData("KekTag")]
        [InlineData("DataTag")]
        public void PqcEnvelopedCryptoService_Should_ThrowArgumentException_ForTruncatedTag(string field)
        {
            // a 12-byte tag is a legal AES-GCM tag size; it must not be accepted in place of the 16-byte one
            Assert.Throws<ArgumentException>(() => DecryptEnvelope(field, GetField(Enveloped.Value, field)[..12]));
        }

        [Fact]
        public void PqcEnvelopedCryptoService_Should_Decrypt_ForEmptyAadInPlaceOfNullAad()
        {
            // null and empty associated data are the same input to AES-GCM
            var enveloped = Envelope.Value.Encrypt(Plaintext, null);

            Assert.Equal(Plaintext, Envelope.Value.Decrypt(WithField(enveloped, "Aad", [])));
        }

        // ------------------------------------------------------------------
        // 5. IKeyWrapper.Unwrap
        // ------------------------------------------------------------------

        // records current behaviour: Bouncy Castle's own InvalidCipherTextException, which is not a CryptographicException
        [Theory]
        [InlineData(0)]
        [InlineData(1)]
        [InlineData(8)]
        [InlineData(15)]
        [InlineData(17)]
        [InlineData(20)]
        [InlineData(33)]
        public void BouncyCastleAesKeyWrap_Should_ThrowInvalidCipherTextException_ForInputOfInvalidLength(int length)
        {
            var random = new Random(Seed);
            var kek = RandomBytes(random, 32);
            var input = RandomBytes(random, length);

            Assert.Throws<InvalidCipherTextException>(() => new BouncyCastleAesKeyWrap().Unwrap(kek, input));
            Assert.Throws<InvalidCipherTextException>(() => new BouncyCastleAesKeyWrap().Unwrap(kek, new byte[length]));
        }

        [Theory]
        [InlineData(16)]
        [InlineData(24)]
        [InlineData(40)]
        public void BouncyCastleAesKeyWrap_Should_ThrowInvalidCipherTextException_ForRandomInputOfValidLength(int length)
        {
            var random = new Random(Seed);
            var kek = RandomBytes(random, 32);
            var input = RandomBytes(random, length);

            Assert.Throws<InvalidCipherTextException>(() => new BouncyCastleAesKeyWrap().Unwrap(kek, input));
            Assert.Throws<InvalidCipherTextException>(() => new BouncyCastleAesKeyWrap().Unwrap(kek, new byte[length]));
        }

        [Fact]
        public void BouncyCastleAesKeyWrap_Should_ThrowInvalidCipherTextException_ForTruncatedOrExtendedWrappedKey()
        {
            var random = new Random(Seed);
            var kek = RandomBytes(random, 32);
            var wrapper = new BouncyCastleAesKeyWrap();
            var wrapped = wrapper.Wrap(kek, RandomBytes(random, 32));

            Assert.Equal(40, wrapped.Length);

            foreach (var length in AllPrefixes(wrapped))
            {
                Assert.Throws<InvalidCipherTextException>(() => wrapper.Unwrap(kek, wrapped[..length]));
            }

            Assert.Throws<InvalidCipherTextException>(() => wrapper.Unwrap(kek, Append(wrapped, 0x00)));
            Assert.Throws<InvalidCipherTextException>(() => wrapper.Unwrap(kek, wrapped.Concat(new byte[8]).ToArray()));
        }

#if NET11_0_OR_GREATER
        // implementations differ: BouncyCastleAesKeyWrap throws InvalidCipherTextException for the same inputs
        [Theory]
        [InlineData(0)]
        [InlineData(1)]
        [InlineData(8)]
        [InlineData(15)]
        [InlineData(17)]
        [InlineData(20)]
        [InlineData(33)]
        public void MicrosoftAesKeyWrap_Should_ThrowArgumentException_ForInputOfInvalidLength(int length)
        {
            var random = new Random(Seed);
            var kek = RandomBytes(random, 32);
            var input = RandomBytes(random, length);

            Assert.Throws<ArgumentException>(() => new MicrosoftAesKeyWrap().Unwrap(kek, input));
            Assert.Throws<ArgumentException>(() => new MicrosoftAesKeyWrap().Unwrap(kek, new byte[length]));
        }

        // implementations differ: BouncyCastleAesKeyWrap throws InvalidCipherTextException for the same inputs
        [Theory]
        [InlineData(16)]
        [InlineData(24)]
        [InlineData(40)]
        public void MicrosoftAesKeyWrap_Should_ThrowCryptographicException_ForRandomInputOfValidLength(int length)
        {
            var random = new Random(Seed);
            var kek = RandomBytes(random, 32);
            var input = RandomBytes(random, length);

            ThrowsCryptographic(() => new MicrosoftAesKeyWrap().Unwrap(kek, input));
            ThrowsCryptographic(() => new MicrosoftAesKeyWrap().Unwrap(kek, new byte[length]));
        }

        // records current behaviour: two exception types for one damaged input, by length alone
        [Fact]
        public void MicrosoftAesKeyWrap_Should_ThrowDifferentExceptions_ForTruncatedOrExtendedWrappedKey()
        {
            var random = new Random(Seed);
            var kek = RandomBytes(random, 32);
            var wrapper = new MicrosoftAesKeyWrap();
            var wrapped = wrapper.Wrap(kek, RandomBytes(random, 32));

            Assert.Equal(40, wrapped.Length);

            foreach (var length in AllPrefixes(wrapped))
            {
                if (length >= 16 && length % 8 == 0)
                {
                    ThrowsCryptographic(() => wrapper.Unwrap(kek, wrapped[..length]));
                }
                else
                {
                    Assert.Throws<ArgumentException>(() => wrapper.Unwrap(kek, wrapped[..length]));
                }
            }

            Assert.Throws<ArgumentException>(() => wrapper.Unwrap(kek, Append(wrapped, 0x00)));
            ThrowsCryptographic(() => wrapper.Unwrap(kek, wrapped.Concat(new byte[8]).ToArray()));
        }
#endif

        // ------------------------------------------------------------------
        // 6. AsymmetricPublicKey / AsymmetricPrivateKey factories
        // ------------------------------------------------------------------

        // records current behaviour: Create(name, bytes) validates nothing - empty, truncated, random and null content are all accepted
        [Fact]
        public void AsymmetricPublicKey_Should_AcceptAnyContent_ForEmptyTruncatedOrRandomInput()
        {
            var random = RandomBytes(new Random(Seed), 40);
            var truncated = MlKem.Value.Public.Content[..100];

            Assert.Empty(AsymmetricPublicKey.Create("ML-KEM-768", []).Content);
            Assert.Equal(truncated, AsymmetricPublicKey.Create("ML-KEM-768", truncated).Content);
            Assert.Equal(random, AsymmetricPublicKey.Create("ML-KEM-768", random).Content);
            Assert.Null(AsymmetricPublicKey.Create("ML-KEM-768", null).Content);
            Assert.Null(AsymmetricPublicKey.Create(null, random).AlgorithmName);

            // a private key is accepted as "public" content, and the algorithm name is never compared with the content
            Assert.Equal("Ed25519", AsymmetricPublicKey.Create("Ed25519", MlKem.Value.Private.Content).AlgorithmName);
        }

        // records current behaviour: same as the public key factory - nothing is validated
        [Fact]
        public void AsymmetricPrivateKey_Should_AcceptAnyContent_ForEmptyTruncatedOrRandomInput()
        {
            var random = RandomBytes(new Random(Seed), 40);
            var truncated = MlKem.Value.Private.Content[..100];

            Assert.Empty(AsymmetricPrivateKey.Create("ML-KEM-768", []).Content);
            Assert.Equal(truncated, AsymmetricPrivateKey.Create("ML-KEM-768", truncated).Content);
            Assert.Equal(random, AsymmetricPrivateKey.Create("ML-KEM-768", random).Content);
            Assert.Null(AsymmetricPrivateKey.Create("ML-KEM-768", null).Content);
            Assert.Null(AsymmetricPrivateKey.Create(null, random).AlgorithmName);
        }

        // records current behaviour: the caller's array is stored, not copied - Dispose of the private key wipes the caller's buffer
        [Fact]
        public void AsymmetricKey_Should_KeepCallerArray_ForContent()
        {
            var publicContent = RandomBytes(new Random(Seed), 8);
            var privateContent = RandomBytes(new Random(Seed), 8);
            var privateKey = AsymmetricPrivateKey.Create("x", privateContent);

            Assert.Same(publicContent, AsymmetricPublicKey.Create("x", publicContent).Content);
            Assert.Same(privateContent, privateKey.Content);

            privateKey.Dispose();

            Assert.Equal(new byte[8], privateContent);
        }

        [Fact]
        public void AsymmetricPrivateKey_Should_NotThrowOnDispose_ForNullContent()
        {
            AsymmetricPrivateKey.Create("x", null).Dispose();
        }

        // the exception comes from Bouncy Castle; for a key of the platform it is still a NullReferenceException (records current behaviour)
        [Fact]
        public void AsymmetricPublicKey_Should_ThrowArgumentNullException_ForNullKeyParameters()
        {
            Assert.Throws<ArgumentNullException>(() => AsymmetricPublicKey.Create((MLKemPublicKeyParameters)null));
            Assert.Throws<ArgumentNullException>(() => AsymmetricPublicKey.Create((MLDsaPublicKeyParameters)null));
            Assert.Throws<ArgumentNullException>(() => AsymmetricPublicKey.Create((SlhDsaPublicKeyParameters)null));
            Assert.Throws<ArgumentNullException>(() => AsymmetricPublicKey.Create((ECPublicKeyParameters)null));
            Assert.Throws<NullReferenceException>(() => AsymmetricPublicKey.Create((MLKem)null));
            Assert.Throws<ArgumentNullException>(() => AsymmetricPublicKey.Create((X25519PublicKeyParameters)null));
            Assert.Throws<ArgumentNullException>(() => AsymmetricPublicKey.Create((Ed25519PublicKeyParameters)null));
        }

        // as for the public key factory
        [Fact]
        public void AsymmetricPrivateKey_Should_ThrowArgumentNullException_ForNullKeyParameters()
        {
            Assert.Throws<ArgumentNullException>(() => AsymmetricPrivateKey.Create((MLKemPrivateKeyParameters)null));
            Assert.Throws<ArgumentNullException>(() => AsymmetricPrivateKey.Create((MLDsaPrivateKeyParameters)null));
            Assert.Throws<ArgumentNullException>(() => AsymmetricPrivateKey.Create((SlhDsaPrivateKeyParameters)null));
            Assert.Throws<ArgumentNullException>(() => AsymmetricPrivateKey.Create((ECPrivateKeyParameters)null));
            Assert.Throws<NullReferenceException>(() => AsymmetricPrivateKey.Create((MLKem)null));
            Assert.Throws<ArgumentNullException>(() => AsymmetricPrivateKey.Create((X25519PrivateKeyParameters)null));
            Assert.Throws<ArgumentNullException>(() => AsymmetricPrivateKey.Create((Ed25519PrivateKeyParameters)null));
        }

        // records current behaviour: the all-zero X25519 key becomes a key object; it is refused only later, at agreement
        [Fact]
        public void AsymmetricPublicKey_Should_AcceptLowOrderPoint_ForX25519KeyParameters()
        {
            var key = AsymmetricPublicKey.Create(new X25519PublicKeyParameters(new byte[32]));

            Assert.Equal("X25519", key.AlgorithmName);

            // as a recipient key the sender refuses it with the exception of Bouncy Castle, as an ephemeral key the recipient with CryptographicException
            Assert.Throws<InvalidOperationException>(() => HybridKeyAgreement.Agree(key.Content, RecommendedSecureRandom.Instance));
            Assert.Throws<InvalidCiphertextException>(() => HybridKeyAgreement.Agree(X25519.Value.Private.Content, key.Content));
        }

        [Fact]
        public void AsymmetricPrivateKey_Should_ThrowCryptographicException_ForPublicOnlyPlatformKey()
        {
            if (!MLKem.IsSupported)
            {
                return;
            }

            using var publicOnly = MLKem.ImportSubjectPublicKeyInfo(MlKem.Value.Public.Content);

            Assert.Equal(MlKem.Value.Public.Content, AsymmetricPublicKey.Create(publicOnly).Content);
            ThrowsCryptographic(() => AsymmetricPrivateKey.Create(publicOnly));
            ThrowsCryptographic(() => AsymmetricKeyPair.Create(publicOnly));
        }

        // ------------------------------------------------------------------
        // helpers
        // ------------------------------------------------------------------

        private static IEnumerable<int> AllPrefixes(byte[] full)
        {
            return Enumerable.Range(0, full.Length);
        }

        /// <summary>
        /// Lengths around the DER header, the middle and the end - never the full length.
        /// </summary>
        private static IEnumerable<int> SamplePrefixes(byte[] full)
        {
            var lengths = new SortedSet<int>
            {
                0, 1, 2, 3, 4, 8, 16, 21, 22, 23, 24, 31, 32, 33, 64, 100,
                full.Length / 4, full.Length / 2,
                full.Length - 65, full.Length - 33, full.Length - 32, full.Length - 2, full.Length - 1
            };

            return lengths.Where(length => length >= 0 && length < full.Length);
        }

        /// <summary>
        /// 1 byte, 16 bytes, the right length, then twenty lengths below 200.
        /// </summary>
        private static List<int> RandomKeyLengths(Random random, int rightLength)
        {
            var lengths = new List<int> { 1, 16, rightLength };

            for (var i = 0; i < 20; i++)
            {
                lengths.Add(random.Next(1, 200));
            }

            return lengths;
        }

        private static byte[] RandomBytes(Random random, int length)
        {
            var bytes = new byte[length];

            random.NextBytes(bytes);

            return bytes;
        }

        private static byte[] Filled(int length, byte value)
        {
            var bytes = new byte[length];

            Array.Fill(bytes, value);

            return bytes;
        }

        private static byte[] Append(byte[] source, byte extra)
        {
            var bytes = new byte[source.Length + 1];

            source.CopyTo(bytes, 0);
            bytes[^1] = extra;

            return bytes;
        }

        private static byte[] FlipBit(byte[] source, int index)
        {
            var bytes = (byte[])source.Clone();

            bytes[index] ^= 0x01;

            return bytes;
        }

        /// <summary>
        /// Overwrites the end of a DER key - where the raw key bytes are - with <paramref name="tail"/>.
        /// </summary>
        private static byte[] ReplaceTail(byte[] source, byte[] tail)
        {
            var bytes = (byte[])source.Clone();

            tail.CopyTo(bytes, bytes.Length - tail.Length);

            return bytes;
        }

        private static byte[] WithBigEndianInt32(byte[] source, int value)
        {
            var bytes = (byte[])source.Clone();

            System.Buffers.Binary.BinaryPrimitives.WriteInt32BigEndian(bytes, value);

            return bytes;
        }

        /// <summary>
        /// Sets the first 12-bit coefficient of an ML-KEM-768 public key to 0xFFF, which is not below q = 3329.
        /// </summary>
        private static byte[] WithUnreducedCoefficient(byte[] spki)
        {
            const int rawKeyLength = 1184;

            var bytes = (byte[])spki.Clone();
            var offset = bytes.Length - rawKeyLength;

            bytes[offset] = 0xFF;
            bytes[offset + 1] = 0xFF;

            return bytes;
        }

        private static IAsymmetricPrivateKey PrivateKey(byte[] content)
        {
            return AsymmetricPrivateKey.Create("hostile", content);
        }

        private static IAsymmetricPublicKey PublicKey(byte[] content)
        {
            return AsymmetricPublicKey.Create("hostile", content);
        }

        // ToIndefiniteLengthBer, WithEcPoint, ReencodeEcKey and FlipX25519TopBit are in EphemeralKeyEncodings

        private static byte[] GenerateEcPublicKey(string curve)
        {
            var generator = new ECKeyPairGenerator();

            generator.Init(new ECKeyGenerationParameters(ECNamedCurveTable.GetOid(curve), RecommendedSecureRandom.Instance));

            return SubjectPublicKeyInfoFactory.CreateSubjectPublicKeyInfo(generator.GenerateKeyPair().Public).GetDerEncoded();
        }

        /// <summary>
        /// SubjectPublicKeyInfo structures with a known algorithm and a broken inside.
        /// </summary>
        private static byte[] KeyBrokenInside(string kind)
        {
            var rsa = new AlgorithmIdentifier(new DerObjectIdentifier("1.2.840.113549.1.1.1"), DerNull.Instance);
            var dsa = new AlgorithmIdentifier(new DerObjectIdentifier("1.2.840.10040.4.1"));
            var ecPoint = SubjectPublicKeyInfo.GetInstance(EcEphemeral.Value.EphemeralPublicKey).PublicKey.GetBytes();

            switch (kind)
            {
                case "RsaKeyWithTruncatedInnerStructure":
                    // the header of a SEQUENCE of 0x0100 bytes, and nothing after it
                    return new SubjectPublicKeyInfo(rsa, [0x30, 0x82, 0x01]).GetDerEncoded();
                case "RsaKeyWithEmptyInnerStructure":
                    return new SubjectPublicKeyInfo(rsa, []).GetDerEncoded();
                case "RsaKeyWithDeeplyNestedInnerStructure":
                    return new SubjectPublicKeyInfo(rsa, NestedSequences(100_000)).GetDerEncoded();
                case "DsaKeyWithOctetStringInPlaceOfInteger":
                    return new SubjectPublicKeyInfo(dsa, new DerOctetString([1, 2, 3]).GetEncoded()).GetDerEncoded();
                case "EcKeyWithoutParameters":
                    return new SubjectPublicKeyInfo(new AlgorithmIdentifier(X9ObjectIdentifiers.IdECPublicKey), ecPoint).GetDerEncoded();
                case "EcKeyWithDeeplyNestedParameters":
                    // put together by hand, so that no encoder has to walk the nesting
                    var algorithm = Tlv(0x30, [.. X9ObjectIdentifiers.IdECPublicKey.GetEncoded(), .. NestedSequences(100_000)]);
                    var bitString = Tlv(0x03, [0x00, .. ecPoint]);
                    return Tlv(0x30, [.. algorithm, .. bitString]);
                case "X25519KeyWithUnusedBitsInBitString":
                    // the octet before the 32 key bytes is the count of unused bits of the BIT STRING
                    var key = (byte[])X25519Ephemeral.Value.EphemeralPublicKey.Clone();
                    key[^33] = 1;
                    return key;
                default:
                    throw new ArgumentOutOfRangeException(nameof(kind), kind, null);
            }
        }

        /// <summary>
        /// Tag and definite length of a DER element with <paramref name="contentLength"/> bytes of content.
        /// </summary>
        private static byte[] DerHeader(byte tag, int contentLength)
        {
            return contentLength switch
            {
                < 0x80 => [tag, (byte)contentLength],
                < 0x100 => [tag, 0x81, (byte)contentLength],
                < 0x10000 => [tag, 0x82, (byte)(contentLength >> 8), (byte)contentLength],
                _ => [tag, 0x83, (byte)(contentLength >> 16), (byte)(contentLength >> 8), (byte)contentLength],
            };
        }

        private static byte[] Tlv(byte tag, byte[] content)
        {
            return [.. DerHeader(tag, content.Length), .. content];
        }

        /// <summary>
        /// <paramref name="depth"/> empty SEQUENCEs, each inside the one before. Built from the inside out, without recursion.
        /// </summary>
        private static byte[] NestedSequences(int depth)
        {
            var headers = new List<byte[]>(depth);
            var innerLength = 0;

            for (var i = 0; i < depth; i++)
            {
                var header = DerHeader(0x30, innerLength);

                headers.Add(header);
                innerLength += header.Length;
            }

            var bytes = new byte[innerLength];
            var offset = 0;

            for (var i = depth - 1; i >= 0; i--)
            {
                headers[i].CopyTo(bytes, offset);
                offset += headers[i].Length;
            }

            return bytes;
        }

        /// <summary>
        /// P-256 keys whose point is not a point of P-256. The key ends with the
        /// uncompressed point: 0x04, 32 bytes of X, 32 bytes of Y.
        /// </summary>
        private static byte[] HostileEcKey(string kind)
        {
            var valid = EcEphemeral.Value.EphemeralPublicKey;
            var key = (byte[])valid.Clone();
            var coordinates = key.AsSpan(key.Length - 64);

            switch (kind)
            {
                case "YBitFlipped":
                    key[^1] ^= 0x01;
                    return key;
                case "XOneYOne":
                    coordinates.Clear();
                    key[^33] = 1;
                    key[^1] = 1;
                    return key;
                case "ZeroZero":
                    coordinates.Clear();
                    return key;
                case "CoordinatesAboveFieldPrime":
                    coordinates.Fill(0xFF);
                    return key;
                case "PointOfSecp256k1LabelledP256":
                    // a genuine point of another curve of the same size, presented under the P-256 identifier
                    var foreign = SubjectPublicKeyInfo.GetInstance(GenerateEcPublicKey("secp256k1")).PublicKey.GetBytes();
                    return WithEcPoint(valid, foreign);
                case "CompressedWithoutSquareRoot":
                    // x = 1: x^3 - 3x + b is not a square mod p, so no point of P-256 has this x
                    var compressed = new byte[33];
                    compressed[0] = 0x02;
                    compressed[^1] = 0x01;
                    return WithEcPoint(valid, compressed);
                case "PointAtInfinity":
                    return WithEcPoint(valid, [0x00]);
                case "EmptyPoint":
                    return WithEcPoint(valid, []);
                default:
                    throw new ArgumentOutOfRangeException(nameof(kind), kind, null);
            }
        }

        // ---------------------------------------------------------------- a key of another type as the classical encapsulation

        public static TheoryData<string> KeysOfAnotherType => new()
        {
            "DSA 16384", "DSA 2048", "Diffie-Hellman 16384", "RSA 16384", "X25519"
        };

        private static byte[] KeyOfAnotherType(string name) => name switch
        {
            "DSA 16384" => HostileKeys.Dsa(16384, 16383),
            "DSA 2048" => HostileKeys.Dsa(2048, 256),
            "Diffie-Hellman 16384" => HostileKeys.DiffieHellman(16384),
            "RSA 16384" => HostileKeys.Rsa(16384, 17),
            "X25519" => X25519.Value.Public.Content,
            _ => throw new ArgumentOutOfRangeException(nameof(name), name, null)
        };

        // The sender writes the classical encapsulation. Bouncy Castle decodes every key type that it knows and checks
        // each with arithmetic, so a DSA or Diffie-Hellman key with numbers of 16 384 bits cost 4 seconds for each
        // ciphertext before its type was compared with the recipient's key. The type is now read first: the error is the
        // one of the comparison and has no error of the decoder inside it.
        [Theory]
        [MemberData(nameof(KeysOfAnotherType))]
        public void Decrypt_Should_RefuseAClassicalEncapsulationOfAnotherType_BeforeItIsDecoded(string name)
        {
            const string expected = "The classical encapsulation of the ciphertext is a key of another type than the recipient's key.";

            var key = KeyOfAnotherType(name);

            void Refused(Action action)
            {
                var error = Assert.Throws<InvalidCiphertextException>(action);

                Assert.Equal(expected, error.Message);
                Assert.Null(error.InnerException);
            }

            Refused(() => DecryptHybrid(classicalEncapsulation: key));
            Refused(() => DecryptEnvelope(nameof(PqcEnvelopedEncryptedData.ClassicalEncapsulation), key));

            // and a recipient with an X25519 key, which every key above but the last differs from
            Refused(() => HybridKeyAgreement.Agree(X25519.Value.Private.Content, name == "X25519" ? Ec.Value.Public.Content : key));
        }

        /// <summary>
        /// Decrypts the EC hybrid ciphertext with single fields replaced; <paramref name="nullField"/> names a field to set to null.
        /// </summary>
        private static byte[] DecryptHybrid(
            byte[] classicalEncapsulation = null,
            byte[] pqcEncapsulation = null,
            byte[] ciphertext = null,
            byte[] nonce = null,
            string nullField = null)
        {
            var good = EcHybrid.Value;
            var hostile = new HybridCiphertext
            {
                ClassicalEncapsulation = nullField == "ClassicalEncapsulation" ? null : classicalEncapsulation ?? good.ClassicalEncapsulation,
                PqcEncapsulation = nullField == "PqcEncapsulation" ? null : pqcEncapsulation ?? good.PqcEncapsulation,
                Ciphertext = nullField == "Ciphertext" ? null : ciphertext ?? good.Ciphertext,
                Nonce = nullField == "Nonce" ? null : nonce ?? good.Nonce,
            };

            return new HybridDecryptor().Decrypt(hostile, Ec.Value.Private, MlKem.Value.Private);
        }

        private static byte[] DecryptEnvelope(string field, byte[] value)
        {
            return Envelope.Value.Decrypt(WithField(Enveloped.Value, field, value));
        }

        private static byte[] GetField(PqcEnvelopedEncryptedData data, string field)
        {
            return (byte[])typeof(PqcEnvelopedEncryptedData).GetProperty(field)!.GetValue(data);
        }

        private static PqcEnvelopedEncryptedData WithField(PqcEnvelopedEncryptedData data, string field, byte[] value)
        {
            byte[] Pick(string name, byte[] current)
            {
                return name == field ? value : current;
            }

            Assert.NotNull(typeof(PqcEnvelopedEncryptedData).GetProperty(field));

            return new PqcEnvelopedEncryptedData
            {
                Encapsulation = Pick(nameof(PqcEnvelopedEncryptedData.Encapsulation), data.Encapsulation),
                ClassicalEncapsulation = Pick(nameof(PqcEnvelopedEncryptedData.ClassicalEncapsulation), data.ClassicalEncapsulation),
                WrappedDek = Pick(nameof(PqcEnvelopedEncryptedData.WrappedDek), data.WrappedDek),
                KekNonce = Pick(nameof(PqcEnvelopedEncryptedData.KekNonce), data.KekNonce),
                KekTag = Pick(nameof(PqcEnvelopedEncryptedData.KekTag), data.KekTag),
                DataNonce = Pick(nameof(PqcEnvelopedEncryptedData.DataNonce), data.DataNonce),
                DataTag = Pick(nameof(PqcEnvelopedEncryptedData.DataTag), data.DataTag),
                Encrypted = Pick(nameof(PqcEnvelopedEncryptedData.Encrypted), data.Encrypted),
                Aad = Pick(nameof(PqcEnvelopedEncryptedData.Aad), data.Aad),
            };
        }
    }
}
