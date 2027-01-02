using System.Security.Cryptography;
using DevOnBike.Heimdall.Cryptography.Abstractions;
using DevOnBike.Heimdall.PostQuantumCryptography;
using DevOnBike.Heimdall.Randomization;
using Microsoft.AspNetCore.DataProtection;
using Org.BouncyCastle.Crypto.Parameters;

namespace DevOnBike.Security.Tests.Pqc
{
    /// <summary>
    /// One signer of the library with a new key pair. <c>OfTheClass</c> is the overload with a secret, called on the class
    /// and not through the interface: an interface method with a body is not visible on a variable of a class type.
    /// </summary>
    internal sealed record SignerRow(ISigner Signer, byte[] PrivateKey, byte[] PublicKey, Func<byte[], ISecret, byte[]> OfTheClass)
    {
        /// <summary>A row for each signer of the library, with the feature of the platform that it needs.</summary>
        public static IReadOnlyDictionary<string, PlatformFeature?> All { get; } = new Dictionary<string, PlatformFeature?>
        {
            ["ed25519"] = null,
            ["ml-dsa"] = null,
            ["slh-dsa"] = null,
            ["ml-dsa-platform"] = PlatformFeature.MlDsa,
            ["slh-dsa-platform"] = PlatformFeature.SlhDsa
        };

        /// <summary>The rows that this machine can run.</summary>
        public static IReadOnlyList<string> Names { get; } =
            All.Where(row => row.Value is not { } feature || PlatformSupport.Has(feature)).Select(row => row.Key).ToArray();

        public static SignerRow Create(string name)
        {
            // the fast parameter set: the default one of SLH-DSA is much slower (half a second for one signature)
            var fast = SlhDsaParameters.slh_dsa_sha2_128f;

            switch (name)
            {
                case "ed25519":
                {
                    var signer = new Ed25519Signer();

                    return Of(signer, new Ed25519KeysGenerator().GenerateKeyPair(), signer.CreateSignature);
                }

                case "ml-dsa":
                {
                    var signer = new MlDsaSigner();

                    return Of(signer, new MlDsaKeysGenerator().GenerateKeyPair(), signer.CreateSignature);
                }

                case "slh-dsa":
                {
                    var signer = new SlhDsaSigner(RecommendedSecureRandom.Instance, fast);

                    return Of(signer, new SlhDsaKeysGenerator(RecommendedSecureRandom.Instance, fast).GenerateKeyPair(), signer.CreateSignature);
                }

#pragma warning disable SYSLIB5006 // experimental API of the platform
                case "ml-dsa-platform":
                {
                    using var key = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa65);
                    var signer = new MicrosoftMlDsaSigner();

                    return new SignerRow(signer, key.ExportPkcs8PrivateKey(), key.ExportSubjectPublicKeyInfo(), signer.CreateSignature);
                }

                case "slh-dsa-platform":
                {
                    using var key = SlhDsa.GenerateKey(SlhDsaAlgorithm.SlhDsaSha2_128f);
                    var signer = new MicrosoftSlhDsaSigner();

                    return new SignerRow(signer, key.ExportPkcs8PrivateKey(), key.ExportSubjectPublicKeyInfo(), signer.CreateSignature);
                }
#pragma warning restore SYSLIB5006

                default:
                    throw new ArgumentOutOfRangeException(nameof(name), name, "no such signer");
            }
        }

        private static SignerRow Of(ISigner signer, IAsymmetricKeyPair pair, Func<byte[], ISecret, byte[]> ofTheClass)
        {
            return new SignerRow(signer, pair.Private.Content, pair.Public.Content, ofTheClass);
        }
    }
}
