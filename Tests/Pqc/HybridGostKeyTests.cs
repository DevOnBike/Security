using System.Formats.Asn1;
using DevOnBike.Heimdall.PostQuantumCryptography;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.CryptoPro;
using Org.BouncyCastle.Asn1.Rosstandart;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Pkcs;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.X509;

namespace DevOnBike.Security.Tests.Pqc
{
    /// <summary>
    /// A recipient key under a GOST R 34.10 identifier is an EC key for Bouncy Castle, so the hybrid schemes took it
    /// before 11.3.0, and the sender side writes the ephemeral key under the identifier of the recipient's key. The
    /// check of the type of the ephemeral key (11.3.0) must keep reading such a ciphertext.
    /// </summary>
    public class HybridGostKeyTests
    {
        public static TheoryData<string> ParameterSets() => new()
        {
            RosstandartObjectIdentifiers.id_tc26_gost_3410_12_256_paramSetA.Id,
            RosstandartObjectIdentifiers.id_tc26_gost_3410_12_512_paramSetA.Id
        };

        [Theory]
        [MemberData(nameof(ParameterSets))]
        public void Agree_Should_ReadTheEphemeralKey_ThatItWroteForAGostRecipient(string parameterSet)
        {
            var oid = new DerObjectIdentifier(parameterSet);
            var digest = parameterSet == RosstandartObjectIdentifiers.id_tc26_gost_3410_12_256_paramSetA.Id
                ? RosstandartObjectIdentifiers.id_tc26_gost_3411_12_256
                : RosstandartObjectIdentifiers.id_tc26_gost_3411_12_512;
            var parameters = new ECGost3410Parameters(new ECNamedDomainParameters(oid, ECGost3410NamedCurves.GetByOid(oid)), oid, digest, null);
            var generator = new ECKeyPairGenerator("ECGOST3410");

            generator.Init(new ECKeyGenerationParameters(parameters, new SecureRandom()));

            var pair = generator.GenerateKeyPair();
            var publicKey = SubjectPublicKeyInfoFactory.CreateSubjectPublicKeyInfo(pair.Public).GetDerEncoded();
            var privateKey = PrivateKeyInfoFactory.CreatePrivateKeyInfo(pair.Private).GetDerEncoded();

            var (secret, ephemeral) = HybridKeyAgreement.Agree(publicKey, new SecureRandom());

            // the case that this test is about: the ephemeral key is not under id-ecPublicKey
            Assert.Equal(AlgorithmOf(publicKey), AlgorithmOf(ephemeral));
            Assert.NotEqual("1.2.840.10045.2.1", AlgorithmOf(ephemeral));

            Assert.Equal(secret, HybridKeyAgreement.Agree(privateKey, ephemeral));
        }

        private static string AlgorithmOf(byte[] subjectPublicKeyInfo) =>
            new AsnReader(subjectPublicKeyInfo, AsnEncodingRules.BER).ReadSequence().ReadSequence().ReadObjectIdentifier();
    }
}
