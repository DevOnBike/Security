using System.Security.Cryptography;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Prng;
using Org.BouncyCastle.Security;

namespace DevOnBike.Heimdall.Randomization
{
    /// <summary>
    /// The random source of the Bouncy Castle based classes of this library: an SP 800-90A CTR-DRBG (AES-256) with
    /// prediction resistance, so it takes fresh entropy before every output.
    /// <para>
    /// The entropy comes from the random number generator of the operating system at every reseed (since 11.3.0).
    /// Before that it came from a Bouncy Castle <c>SecureRandom</c> made with its default constructor, which is a
    /// SHA-256 generator that reads the operating system one time, when it is made: two copies of one process state
    /// (a virtual machine or container started from a snapshot, a forked process) then produced the same keys.
    /// </para>
    /// </summary>
    public class RecommendedSecureRandom
    {
        public static readonly SecureRandom Instance = Build();

        /// <summary>
        /// The generator the DRBG reseeds from. It must read the operating system at each call and must hold no state
        /// of its own that a copy of the process could repeat; <c>new SecureRandom()</c> does not meet that.
        /// </summary>
        internal static CryptoApiRandomGenerator CreateEntropyGenerator() => new CryptoApiRandomGenerator();

        private static SecureRandom Build()
        {
            // Prediction Resistance: Set to 'true' for most cryptographic uses.
            //    This tells the DRBG to reseed itself frequently by drawing fresh
            //    entropy from the entropy source. This makes it much harder for an
            //    adversary to predict future outputs even if they somehow compromise
            //    the DRBG's internal state at one point in time.
            const bool predictionResistant = true;
            
            // 1. Entropy Source:
            //    The generator of the operating system, asked again at every reseed. Do not put "new SecureRandom()"
            //    here: that is a SHA-256 generator seeded from the operating system once, so every later "reseed" of
            //    the DRBG would be a deterministic function of state that a snapshot of the process copies.
            var entropySourceProvider = new BasicEntropySourceProvider(new SecureRandom(CreateEntropyGenerator()), true);

            // 2. Block Cipher: AES is the recommended choice for modern applications.
            //    Use a strong key size, typically AES-256.
            var cipher = AesUtilities.CreateEngine();
            const int keySizeInBits = 256; // AES-256

            // 3. Nonce (initial vector):
            //    This must be truly unique for each *instantiation* of the DRBG.
            //    It helps to ensure that if you create multiple SecureRandom instances,
            //    their initial states are distinct, even if seeded at similar times.
            //    The nonce size should generally match the block size of the cipher.
            var nonce = new byte[cipher.GetBlockSize()];

            // Get random bytes for the nonce from a good entropy source.
            // You can use the initial entropy source's SecureRandom for this.
            // Or, if using the default BouncyCastle SecureRandom directly for the builder,
            // you could use an independent SecureRandom for just the nonce.
            RandomNumberGenerator.Fill(nonce);

            return new SP800SecureRandomBuilder(entropySourceProvider)
                .SetPersonalizationString("DevOnBike.Heimdall"u8.ToArray())
                .BuildCtr(cipher, keySizeInBits, nonce, predictionResistant);
        }
    }
}