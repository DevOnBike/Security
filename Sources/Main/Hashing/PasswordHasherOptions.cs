namespace DevOnBike.Heimdall.Hashing
{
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

        public int SaltSize { get; set; } = 32; // 32 bytes = 256 bits
        public int HashSize { get; set; } = 32; // 32 bytes = 256 bits

        /// <summary>
        /// The delimiter used to separate parts of the stored hash string.
        /// </summary>
        public char Delimiter { get; set; } = ';';

        public static readonly PasswordHasherOptions Default = new();
    }
}
