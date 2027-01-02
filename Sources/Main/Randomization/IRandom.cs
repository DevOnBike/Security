using DevOnBike.Heimdall.Primitives;
namespace DevOnBike.Heimdall.Randomization
{
    /// <summary>
    /// Source of cryptographically secure random numbers for nonces, salts and keys.
    /// <see cref="DefaultRandom"/> (the generator of the operating system, through <c>RandomNumberGenerator</c>) is the
    /// recommended implementation; <see cref="BouncyCastleRandom"/> is an SP 800-90A CTR-DRBG of Bouncy Castle.
    /// <para>
    /// The AEAD classes take their nonces from this interface, and a nonce that repeats under one key breaks
    /// ChaCha20-Poly1305 and AES-GCM. Use a generator with a fixed seed or a fixed output in tests only.
    /// </para>
    /// </summary>
    public interface IRandom
    {
        /// <summary>Returns a random integer that is not negative.</summary>
        int Next();
        /// <summary>Fills the whole array with random bytes.</summary>
        void Fill(byte[] toFill);
        /// <summary>Fills the whole span with random bytes.</summary>
        void Fill(Span<byte> toFill);
        /// <summary>
        /// Returns a new array of <paramref name="numBytes"/> random bytes. It is an ordinary array, which the garbage
        /// collector can move. For a key, fill a buffer that never moves (<see cref="SafeByteArray.Create(int)"/>)
        /// with <see cref="Fill(Span{byte})"/>.
        /// </summary>
        byte[] GenerateSeed(int numBytes);
    }
}