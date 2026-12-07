using DevOnBike.Heimdall.PostQuantumCryptography;
using Org.BouncyCastle.Crypto.Agreement;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Security;

namespace DevOnBike.Security.Tests.Pqc
{
    public sealed class X25519Tests
    {
        [Fact]
        public void GenerateKeyPair_Should_ProduceUsableAgreementKeys()
        {
            var generator = new X25519KeysGenerator();

            var alice = generator.GenerateKeyPair();
            var bob = generator.GenerateKeyPair();

            // Keys are stored as DER; prove they parse and agree on a shared secret.
            var alicePrivate = (X25519PrivateKeyParameters)PrivateKeyFactory.CreateKey(alice.Private.Content);
            var alicePublic = (X25519PublicKeyParameters)PublicKeyFactory.CreateKey(alice.Public.Content);
            var bobPrivate = (X25519PrivateKeyParameters)PrivateKeyFactory.CreateKey(bob.Private.Content);
            var bobPublic = (X25519PublicKeyParameters)PublicKeyFactory.CreateKey(bob.Public.Content);

            var secretA = new byte[32];
            var secretB = new byte[32];

            var agreementA = new X25519Agreement();
            agreementA.Init(alicePrivate);
            agreementA.CalculateAgreement(bobPublic, secretA, 0);

            var agreementB = new X25519Agreement();
            agreementB.Init(bobPrivate);
            agreementB.CalculateAgreement(alicePublic, secretB, 0);

            Assert.Equal(secretA, secretB);
            Assert.NotEqual(new byte[32], secretA);
        }
    }
}
