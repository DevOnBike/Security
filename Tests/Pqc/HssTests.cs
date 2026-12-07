using System.Text;
using DevOnBike.Heimdall.PostQuantumCryptography;
using DevOnBike.Heimdall.Randomization;
using Org.BouncyCastle.Pqc.Crypto.Lms;
using HssSigner = DevOnBike.Heimdall.PostQuantumCryptography.HssSigner;

namespace DevOnBike.Security.Tests.Pqc
{
    /// <summary>
    /// HSS/LMS (SP 800-208) stateful signatures: roundtrip, state advancement
    /// (the whole point of the scheme), and exhaustion. Tests use tree height 5
    /// (32 signatures) to stay fast; the production default is height 10.
    /// </summary>
    public sealed class HssTests
    {
        private static readonly byte[] Data = Encoding.UTF8.GetBytes("firmware image to sign with HSS/LMS");

        [Fact]
        public void SignThenVerify_Should_Roundtrip()
        {
            var keyPair = CreateGenerator().GenerateKeyPair();
            var signer = new HssSigner();

            var result = signer.CreateSignature(Data, keyPair.Private.Content);

            Assert.True(signer.VerifySignature(Data, result.Signature, keyPair.Public.Content));
            Assert.False(signer.VerifySignature(Encoding.UTF8.GetBytes("other"), result.Signature, keyPair.Public.Content));
        }

        [Fact]
        public void CreateSignature_Should_AdvanceState()
        {
            var keyPair = CreateGenerator().GenerateKeyPair();
            var signer = new HssSigner();
            var initialRemaining = signer.GetRemainingSignatures(keyPair.Private.Content);

            var result = signer.CreateSignature(Data, keyPair.Private.Content);

            // the returned key must be a NEW state, one usage further on
            Assert.NotEqual(keyPair.Private.Content, result.UpdatedPrivateKey);
            Assert.Equal(initialRemaining - 1, result.RemainingSignatures);
            Assert.Equal(initialRemaining - 1, signer.GetRemainingSignatures(result.UpdatedPrivateKey));
        }

        [Fact]
        public void ReusingStaleState_Should_ProduceIdenticalOneTimeKeyUsage()
        {
            // demonstrates WHY the updated key must be persisted: signing twice from
            // the same stored state reuses the same one-time key (identical signatures
            // here; with different messages this would let an attacker forge).
            var keyPair = CreateGenerator().GenerateKeyPair();
            var signer = new HssSigner();

            var first = signer.CreateSignature(Data, keyPair.Private.Content);
            var second = signer.CreateSignature(Data, keyPair.Private.Content); // stale state!

            Assert.Equal(first.Signature, second.Signature);

            // the safe sequence uses the advanced state and gets a fresh one-time key
            var third = signer.CreateSignature(Data, first.UpdatedPrivateKey);

            Assert.NotEqual(first.Signature, third.Signature);
        }

        [Fact]
        public void CreateSignature_Should_Throw_WhenStateIsExhausted()
        {
            // height 5 => 32 signatures in total
            var keyPair = CreateGenerator().GenerateKeyPair();
            var signer = new HssSigner();
            var privateKey = keyPair.Private.Content;

            for (var i = 0; i < 32; i++)
            {
                privateKey = signer.CreateSignature(Data, privateKey).UpdatedPrivateKey;
            }

            Assert.Equal(0, signer.GetRemainingSignatures(privateKey));

            var exhausted = privateKey;

            Assert.ThrowsAny<Exception>(() => { signer.CreateSignature(Data, exhausted); });
        }

        private static HssKeysGenerator CreateGenerator()
        {
            return new HssKeysGenerator(
                RecommendedSecureRandom.Instance,
                new LmsParameters(LMSigParameters.lms_sha256_n32_h5, LMOtsParameters.sha256_n32_w4));
        }
    }
}
