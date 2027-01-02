using DevOnBike.Heimdall.Cryptography.Abstractions;
using DevOnBike.Heimdall.PostQuantumCryptography;
using DevOnBike.Heimdall.PostQuantumCryptography.Abstractions;
using Microsoft.AspNetCore.DataProtection;

namespace DevOnBike.Security.Tests.Pqc
{
    /// <summary>
    /// One KEM of the library with a new key pair. <c>OfTheClass</c> is the overload with a secret, called on the class and
    /// not through the interface: an interface method with a body is not visible on a variable of a class type.
    /// </summary>
    internal sealed record KemRow(IEncapsulation Kem, IAsymmetricKeyPair Keys, Func<ISecret, byte[], byte[]> OfTheClass)
    {
        /// <summary>A row for each KEM of the library, with the feature of the platform that it needs.</summary>
        public static IReadOnlyDictionary<string, PlatformFeature?> All { get; } = new Dictionary<string, PlatformFeature?>
        {
            ["ml-kem"] = null,
            ["crystals-kyber"] = null,
            ["ml-kem-platform"] = PlatformFeature.MlKem,
#if NET11_0_OR_GREATER
            ["composite-ml-kem"] = PlatformFeature.CompositeMlKem
#endif
        };

        /// <summary>The rows that this machine can run.</summary>
        public static IReadOnlyList<string> Names { get; } =
            All.Where(row => row.Value is not { } feature || PlatformSupport.Has(feature)).Select(row => row.Key).ToArray();

        public static KemRow Create(string name)
        {
            switch (name)
            {
                case "ml-kem":
                {
                    var kem = new MlKemEncapsulation();

                    return new KemRow(kem, new MlKemKeysGenerator().GenerateKeyPair(), kem.Decapsulate);
                }

#pragma warning disable CS0618 // the obsolete name of the class above
                case "crystals-kyber":
                {
                    var kem = new CrystalsKyberEncapsulation();

                    return new KemRow(kem, new MlKemKeysGenerator().GenerateKeyPair(), kem.Decapsulate);
                }
#pragma warning restore CS0618

#pragma warning disable SYSLIB5006 // experimental API of the platform
                case "ml-kem-platform":
                {
                    var kem = new MicrosoftMlKemEncapsulation();

                    return new KemRow(kem, new MicrosoftMlKemKeysGenerator().GenerateKeyPair(), kem.Decapsulate);
                }

#if NET11_0_OR_GREATER
                case "composite-ml-kem":
                {
                    var kem = new CompositeMlKemEncapsulation();

                    return new KemRow(kem, new CompositeMlKemKeysGenerator().GenerateKeyPair(), kem.Decapsulate);
                }
#endif
#pragma warning restore SYSLIB5006

                default:
                    throw new ArgumentOutOfRangeException(nameof(name), name, "no such KEM");
            }
        }
    }
}
