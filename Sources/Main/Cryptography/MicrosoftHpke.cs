#if NET11_0_OR_GREATER
using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;
using DevOnBike.Heimdall.Cryptography.Abstractions;
using DevOnBike.Heimdall.Primitives;

namespace DevOnBike.Heimdall.Cryptography
{
    /// <summary>
    /// HPKE (RFC 9180) single-shot seal/open using the built-in <see cref="Hpke"/>
    /// class (.NET 11, experimental). The default suite is post-quantum hybrid:
    /// ML-KEM-768 + P-256 KEM, HKDF-SHA256, AES-256-GCM — one recipient key pair
    /// covers both the classical and the post-quantum component.
    /// Check <see cref="Hpke.IsSupported(HpkeSuite)"/> before use.
    /// Keys are the raw HPKE encapsulation / decapsulation keys of the suite
    /// (<see cref="Hpke.ExportEncapsulationKey()"/> / <see cref="Hpke.ExportDecapsulationKey()"/>).
    /// </summary>
    [Experimental("SYSLIB5009")]
    public class MicrosoftHpke : IHpke
    {
        /// <summary>
        /// Post-quantum hybrid default suite: MLKEM768_P256 / HKDF_SHA256 / AES_256_GCM.
        /// </summary>
        public static HpkeSuite RecommendedSuite { get; } =
            new(HpkeKem.MLKEM768_P256, HpkeKdf.HKDF_SHA256, HpkeAead.AES_256_GCM);

        private readonly HpkeSuite _suite;

        public MicrosoftHpke(HpkeSuite suite)
        {
            _suite = suite;
        }

        public MicrosoftHpke() : this(RecommendedSuite)
        {
        }

        /// <summary>
        /// Generates a recipient key pair for the suite.
        /// </summary>
        public (byte[] EncapsulationKey, byte[] DecapsulationKey) GenerateKeyPair()
        {
            using var hpke = Hpke.GenerateKey(_suite);

            // the private key: moved into an array that never moves, and the array of the platform is wiped
            return (hpke.ExportEncapsulationKey(), SecretBytes.Own(hpke.ExportDecapsulationKey()));
        }

        /// <summary>
        /// Single-shot HPKE base-mode seal to the recipient's encapsulation (public) key.
        /// </summary>
        public (byte[] EncapsulatedSecret, byte[] Ciphertext) Seal(
            byte[] recipientEncapsulationKey,
            byte[] plaintext,
            byte[]? associatedData = null,
            byte[]? info = null)
        {
            using var hpke = Hpke.ImportEncapsulationKey(_suite, recipientEncapsulationKey);

            hpke.Seal(plaintext, out var encapsulatedSecret, out var ciphertext,
                associatedData ?? [], info ?? []);

            return (encapsulatedSecret, ciphertext);
        }

        /// <summary>
        /// Single-shot HPKE base-mode open with the recipient's decapsulation (private) key.
        /// </summary>
        public byte[] Open(
            byte[] recipientDecapsulationKey,
            byte[] encapsulatedSecret,
            byte[] ciphertext,
            byte[]? associatedData = null,
            byte[]? info = null)
        {
            using var hpke = Hpke.ImportDecapsulationKey(_suite, recipientDecapsulationKey);

            return hpke.Open(encapsulatedSecret, ciphertext, associatedData ?? [], info ?? []);
        }
    }
}
#endif
