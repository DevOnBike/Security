using System.Text;
using DevOnBike.Heimdall.PostQuantumCryptography;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Pkcs;
using Org.BouncyCastle.Utilities.Encoders;
using Org.BouncyCastle.X509;

namespace DevOnBike.Security.Tests.Pqc
{
    /// <summary>
    /// Ed25519 (RFC 8032) — known-answer vectors from RFC 8032 §7.1 plus
    /// roundtrip and negative tests through the library's own abstractions.
    /// </summary>
    public sealed class Ed25519Tests
    {
        /// <summary>
        /// RFC 8032 §7.1 TEST 1 (empty message) and TEST 2 (one byte 0x72).
        /// </summary>
        [Theory]
        [InlineData(
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
            "",
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")]
        [InlineData(
            "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
            "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
            "72",
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00")]
        public void Signer_Should_MatchRfc8032KnownAnswerVectors(
            string seedHex, string publicHex, string messageHex, string signatureHex)
        {
            var privateKey = new Ed25519PrivateKeyParameters(Hex.Decode(seedHex));
            var publicKey = new Ed25519PublicKeyParameters(Hex.Decode(publicHex));
            var privateDer = PrivateKeyInfoFactory.CreatePrivateKeyInfo(privateKey).GetDerEncoded();
            var publicDer = SubjectPublicKeyInfoFactory.CreateSubjectPublicKeyInfo(publicKey).GetDerEncoded();
            var message = messageHex.Length == 0 ? [] : Hex.Decode(messageHex);

            var signer = new Ed25519Signer();

            var signature = signer.CreateSignature(message, privateDer);

            Assert.Equal(signatureHex, Hex.ToHexString(signature));
            Assert.True(signer.VerifySignature(message, signature, publicDer));
        }

        [Fact]
        public void SignThenVerify_Should_Roundtrip_WithGeneratedKeys()
        {
            var keyPair = new Ed25519KeysGenerator().GenerateKeyPair();
            var signer = new Ed25519Signer();
            var data = Encoding.UTF8.GetBytes("message signed with Ed25519");

            var signature = signer.CreateSignature(data, keyPair);

            Assert.True(signer.VerifySignature(data, signature, keyPair));
            Assert.Equal(64, signature.Length);
        }

        [Fact]
        public void Verify_Should_Fail_ForTamperedDataSignatureOrKey()
        {
            var generator = new Ed25519KeysGenerator();
            var keyPair = generator.GenerateKeyPair();
            var otherKeyPair = generator.GenerateKeyPair();
            var signer = new Ed25519Signer();
            var data = Encoding.UTF8.GetBytes("original");

            var signature = signer.CreateSignature(data, keyPair);

            Assert.False(signer.VerifySignature(Encoding.UTF8.GetBytes("tampered"), signature, keyPair));
            Assert.False(signer.VerifySignature(data, signature, otherKeyPair));

            signature[0] ^= 0xFF;

            Assert.False(signer.VerifySignature(data, signature, keyPair));
        }
    }
}
