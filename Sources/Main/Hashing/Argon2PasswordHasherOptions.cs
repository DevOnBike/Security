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

        /// <summary>Salt length in bytes for new hashes (8 to <see cref="MaxSaltSizeOnVerify"/>).</summary>
        public int SaltSize { get; set; } = 16; // 128-bit, RFC 9106 recommended minimum

        /// <summary>Hash length in bytes for new hashes (16 to <see cref="MaxHashSizeOnVerify"/>).</summary>
        public int HashSize { get; set; } = 32; // 256-bit

        /// <summary>
        /// Bounds accepted when verifying an existing hash. They block downgrade attacks
        /// (absurdly cheap parameters in a tampered record) and denial of service
        /// (absurdly expensive parameters forcing a huge allocation).
        /// </summary>
        public int MinMemoryKbOnVerify { get; set; } = 8_192; // 8 MiB
        /// <summary>Lowest number of passes accepted when verifying an existing hash.</summary>
        public int MinIterationsOnVerify { get; set; } = 1;

        /// <summary>
        /// Highest memory cost (KiB) accepted when verifying. <c>0</c> (the default) means <b>derived</b>: four times
        /// <see cref="MemoryKb"/>, but at least <see cref="DerivedFloorMemoryKb"/> (256 MiB, which covers the common
        /// "moderate" profiles of other libraries), so records of a stronger configuration (another instance of a rolling upgrade,
        /// a later or earlier setting) still verify while a tampered record cannot demand 1 GiB. At most <see cref="HardMaxMemoryKb"/>
        /// either way. Note that the worst record accepted this way costs several times a normal verification: lower the bounds
        /// explicitly if every hash in your store is created by this configuration.
        /// </summary>
        public int MaxMemoryKbOnVerify { get; set; }

        /// <summary>Highest number of passes accepted when verifying; <c>0</c> = derived: four times <see cref="Iterations"/>, at least <see cref="DerivedFloorIterations"/> (8). At most <see cref="HardMaxIterations"/>.</summary>
        public int MaxIterationsOnVerify { get; set; }

        /// <summary>Highest parallelism accepted when verifying; <c>0</c> = derived: four times <see cref="Parallelism"/>, at least <see cref="DerivedFloorParallelism"/> (8). At most <see cref="HardMaxParallelism"/>.</summary>
        public int MaxParallelismOnVerify { get; set; }

        /// <summary>Longest salt accepted when verifying.</summary>
        public int MaxSaltSizeOnVerify { get; set; } = 64;

        /// <summary>Longest hash accepted when verifying.</summary>
        public int MaxHashSizeOnVerify { get; set; } = 64;

        /// <summary>Absolute ceilings, whatever is configured: 1 GiB, 64 passes, 64 lanes.</summary>
        public const int HardMaxMemoryKb = 1_048_576, HardMaxIterations = 64, HardMaxParallelism = 64;

        /// <summary>Lowest values the derived upper bounds can take: 256 MiB, 8 passes, 8 lanes.</summary>
        public const int DerivedFloorMemoryKb = 262_144, DerivedFloorIterations = 8, DerivedFloorParallelism = 8;

        internal const int MinSaltSize = 8, MinHashSize = 16;

        internal int EffectiveMaxMemoryKb => MaxMemoryKbOnVerify > 0 ? MaxMemoryKbOnVerify : (int)Math.Min(Math.Max(4L * MemoryKb, DerivedFloorMemoryKb), HardMaxMemoryKb);
        internal int EffectiveMaxIterations => MaxIterationsOnVerify > 0 ? MaxIterationsOnVerify : Math.Min(Math.Max(4 * Iterations, DerivedFloorIterations), HardMaxIterations);
        internal int EffectiveMaxParallelism => MaxParallelismOnVerify > 0 ? MaxParallelismOnVerify : Math.Min(Math.Max(4 * Parallelism, DerivedFloorParallelism), HardMaxParallelism);

        /// <summary>
        /// Rejects a configuration that would create hashes this hasher refuses to verify (locking every user out without an
        /// error at creation time), that Argon2 cannot compute, or whose explicit bounds exceed the hard ceilings.
        /// </summary>
        internal void Validate()
        {
            static void Check(bool condition, string message)
            {
                if (!condition)
                {
                    throw new ArgumentException(message, nameof(Argon2PasswordHasherOptions));
                }
            }

            Check(MaxMemoryKbOnVerify is >= 0 and <= HardMaxMemoryKb, $"MaxMemoryKbOnVerify must be 0 (derived) or at most {HardMaxMemoryKb} KiB.");
            Check(MaxIterationsOnVerify is >= 0 and <= HardMaxIterations, $"MaxIterationsOnVerify must be 0 (derived) or at most {HardMaxIterations}.");
            Check(MaxParallelismOnVerify is >= 0 and <= HardMaxParallelism, $"MaxParallelismOnVerify must be 0 (derived) or at most {HardMaxParallelism}.");
            Check(MinMemoryKbOnVerify >= 8 && MinMemoryKbOnVerify <= EffectiveMaxMemoryKb, "MinMemoryKbOnVerify must be at least 8 and not above the maximum.");
            Check(MinIterationsOnVerify >= 1 && MinIterationsOnVerify <= EffectiveMaxIterations, "MinIterationsOnVerify must be at least 1 and not above the maximum.");
            Check(MemoryKb >= MinMemoryKbOnVerify && MemoryKb <= EffectiveMaxMemoryKb && MemoryKb <= HardMaxMemoryKb,
                "MemoryKb must lie within the memory bounds for verification, otherwise new hashes could not be verified.");
            Check(Iterations >= MinIterationsOnVerify && Iterations <= EffectiveMaxIterations,
                "Iterations must lie within the bounds for verification, otherwise new hashes could not be verified.");
            Check(Parallelism >= 1 && Parallelism <= EffectiveMaxParallelism, "Parallelism must lie within [1, maximum for verification].");
            Check(MemoryKb >= 8 * Parallelism, "Argon2 needs at least 8 KiB of memory per lane (MemoryKb >= 8 * Parallelism).");
            Check(MaxSaltSizeOnVerify >= MinSaltSize && MaxSaltSizeOnVerify <= 1024, "MaxSaltSizeOnVerify must be between 8 and 1024.");
            Check(MaxHashSizeOnVerify >= MinHashSize && MaxHashSizeOnVerify <= 1024, "MaxHashSizeOnVerify must be between 16 and 1024.");
            Check(SaltSize >= MinSaltSize && SaltSize <= MaxSaltSizeOnVerify, "SaltSize must lie within [8, MaxSaltSizeOnVerify].");
            Check(HashSize >= MinHashSize && HashSize <= MaxHashSizeOnVerify, "HashSize must lie within [16, MaxHashSizeOnVerify].");
        }

        /// <summary>
        /// The instance the hasher uses when it is created without options. It is shared and its properties can be set:
        /// do not change it, create your own instance instead.
        /// </summary>
        public static readonly Argon2PasswordHasherOptions Default = new();
    }
}
