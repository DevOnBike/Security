namespace DevOnBike.Heimdall.Hashing
{
    /// <summary>
    /// Options for <see cref="Argon2idPasswordHasher"/>.
    /// Defaults follow the OWASP Password Storage Cheat Sheet first-choice configuration
    /// for Argon2id: m = 19 MiB, t = 2, p = 1.
    /// </summary>
    public class Argon2PasswordHasherOptions
    {
        /// <summary>Memory cost in KiB used when creating new hashes. OWASP: 19 456 KiB (19 MiB).</summary>
        public int MemoryKb { get; set; } = 19_456;

        /// <summary>Number of passes (t) used when creating new hashes. OWASP: 2.</summary>
        public int Iterations { get; set; } = 2;

        /// <summary>Degree of parallelism (p) used when creating new hashes. OWASP: 1.</summary>
        public int Parallelism { get; set; } = 1;

        public int SaltSize { get; set; } = 16; // 128-bit, RFC 9106 recommended minimum
        public int HashSize { get; set; } = 32; // 256-bit

        /// <summary>
        /// Bounds accepted when verifying an existing hash. They block downgrade attacks
        /// (absurdly cheap parameters in a tampered record) and denial of service
        /// (absurdly expensive parameters forcing a huge allocation).
        /// </summary>
        public int MinMemoryKbOnVerify { get; set; } = 8_192; // 8 MiB
        public int MaxMemoryKbOnVerify { get; set; } = 1_048_576; // 1 GiB
        public int MinIterationsOnVerify { get; set; } = 1;
        public int MaxIterationsOnVerify { get; set; } = 16;
        public int MaxParallelismOnVerify { get; set; } = 8;

        public static readonly Argon2PasswordHasherOptions Default = new();
    }
}
