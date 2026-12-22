namespace DevOnBike.Heimdall.Hashing
{
    /// <summary>
    /// Options for <see cref="Pbkdf2PasswordHasher"/>. The defaults follow the OWASP Password Storage Cheat Sheet for
    /// PBKDF2-HMAC-SHA256.
    /// <para>
    /// The "OnVerify" bounds apply to stored records, which an attacker may have written: a record outside them is
    /// not verified. A combination that cannot work, for example one under which the hasher would refuse its own new
    /// records, is rejected with <see cref="ArgumentException"/> when the hasher is created and again by every
    /// <c>Hash</c> call.
    /// </para>
    /// </summary>
    public class PasswordHasherOptions
    {
        /// <summary>
        /// Work factor used when creating new hashes.
        /// Default follows the OWASP Password Storage Cheat Sheet recommendation
        /// for PBKDF2-HMAC-SHA256 (600 000 iterations). Do not lower this for new
        /// hashes unless you have measured a hard performance constraint.
        /// </summary>
        public int Iterations { get; set; } = 600_000;

        /// <summary>
        /// Lowest iteration count accepted when verifying an existing hash.
        /// Protects against downgrade attacks via tampered stored hashes
        /// (e.g. an attacker rewriting a record to "1;...;..." so the password
        /// becomes trivially brute-forceable after a leak).
        /// NIST SP 800-132 sets the absolute floor at 1 000; keep it as low as the
        /// weakest legacy hash still present in your storage, and rehash on login.
        /// </summary>
        public int MinIterationsOnVerify { get; set; } = 1_000;

        /// <summary>
        /// Highest iteration count accepted when verifying an existing hash.
        /// Protects against denial of service via a crafted stored hash with an
        /// absurd iteration count (e.g. int.MaxValue).
        /// </summary>
        public int MaxIterationsOnVerify { get; set; } = 10_000_000;

        /// <summary>Salt length in bytes for new hashes (8 to <see cref="MaxSaltSizeOnVerify"/>).</summary>
        public int SaltSize { get; set; } = 32; // 32 bytes = 256 bits

        /// <summary>Derived key length in bytes for new hashes (16 to <see cref="MaxHashSizeOnVerify"/>).</summary>
        public int HashSize { get; set; } = 32; // 32 bytes = 256 bits

        /// <summary>
        /// Longest salt accepted when verifying. The salt of a stored record is attacker-influenced input
        /// when the store is compromised or the record comes from outside; bounding it bounds the work and memory per attempt.
        /// </summary>
        public int MaxSaltSizeOnVerify { get; set; } = 64;

        /// <summary>
        /// Longest derived key accepted when verifying. PBKDF2 runs once per output block, so a record that asks for a
        /// 4 KB hash multiplies the work of <see cref="MaxIterationsOnVerify"/> by the number of blocks: the iteration bound alone is not enough.
        /// </summary>
        public int MaxHashSizeOnVerify { get; set; } = 64;

        /// <summary>
        /// The delimiter of the earlier record format <c>ITERATIONS;SALT;HASH</c>, which is still verified.
        /// New records are PHC strings (<c>$pbkdf2-sha256$i=600000$salt$hash</c>) and do not use it.
        /// </summary>
        public char Delimiter { get; set; } = ';';

        /// <summary>Shortest salt and derived key a record must have to be verified (a degenerate record proves nothing).</summary>
        internal const int MinSaltSize = 8, MinHashSize = 16;

        /// <summary>
        /// Rejects a configuration that would create hashes the same hasher refuses to verify (which would lock every user out
        /// without any error at creation time), or that cannot work at all.
        /// </summary>
        internal void Validate()
        {
            static void Check(bool condition, string message)
            {
                if (!condition)
                {
                    throw new ArgumentException(message, nameof(PasswordHasherOptions));
                }
            }

            Check(MinIterationsOnVerify >= 1 && MinIterationsOnVerify <= MaxIterationsOnVerify,
                "MinIterationsOnVerify must be at least 1 and not above MaxIterationsOnVerify.");
            Check(Iterations >= MinIterationsOnVerify && Iterations <= MaxIterationsOnVerify,
                "Iterations must lie within [MinIterationsOnVerify, MaxIterationsOnVerify], otherwise new hashes could not be verified.");
            Check(MaxSaltSizeOnVerify >= MinSaltSize && MaxSaltSizeOnVerify <= 1024, "MaxSaltSizeOnVerify must be between 8 and 1024.");
            Check(MaxHashSizeOnVerify >= MinHashSize && MaxHashSizeOnVerify <= 1024, "MaxHashSizeOnVerify must be between 16 and 1024.");
            Check(SaltSize >= MinSaltSize && SaltSize <= MaxSaltSizeOnVerify, "SaltSize must lie within [8, MaxSaltSizeOnVerify].");
            Check(HashSize >= MinHashSize && HashSize <= MaxHashSizeOnVerify, "HashSize must lie within [16, MaxHashSizeOnVerify].");
            Check(Delimiter != '$' && !char.IsAsciiLetterOrDigit(Delimiter) && Delimiter is not ('+' or '/' or '='),
                "Delimiter must not be '$', a letter, a digit or one of + / = (standard Base64 characters).");
        }

        /// <summary>
        /// The instance the hasher uses when it is created without options. It is shared and its properties can be set:
        /// do not change it, create your own instance instead.
        /// </summary>
        public static readonly PasswordHasherOptions Default = new();
    }
}
