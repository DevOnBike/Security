using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using DevOnBike.Heimdall.Hashing.Abstractions;
using DevOnBike.Heimdall.Primitives;
using DevOnBike.Heimdall.Randomization;
using Microsoft.Extensions.Options;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;

namespace DevOnBike.Heimdall.Hashing
{
    /// <summary>
    /// Password hashing and verification using Argon2id (RFC 9106) — the first-choice
    /// algorithm of the OWASP Password Storage Cheat Sheet. Defaults: m = 19 MiB, t = 2, p = 1,
    /// 16-byte random salt, 32-byte hash.
    /// Hashes are stored in the standard PHC string format:
    /// <c>$argon2id$v=19$m=19456,t=2,p=1$&lt;salt&gt;$&lt;hash&gt;</c> (Base64 without padding),
    /// so they are interoperable with other Argon2 implementations.
    /// </summary>
    public class Argon2idPasswordHasher : IRecommendedPasswordHasher
    {
        private const string Prefix = "$argon2id$";

        private readonly IOptions<Argon2PasswordHasherOptions> _options;
        private readonly IRandom _random;

        public Argon2idPasswordHasher(IOptions<Argon2PasswordHasherOptions> options, IRandom random)
        {
            ArgumentNullException.ThrowIfNull(options);
            ArgumentNullException.ThrowIfNull(random);

            var value = options.Value ?? throw new ArgumentException("The options have no value.", nameof(options));

            value.Validate();

            _options = options;
            _random = random;
        }

        public Argon2idPasswordHasher(IRandom random)
            : this(Options.Create(Argon2PasswordHasherOptions.Default), random)
        {
        }

        public string Hash(string password)
        {
            var options = _options.Value;

            options.Validate(); // the options object is mutable: a later change must not create records Verify refuses

            var salt = new byte[options.SaltSize];

            _random.Fill(salt);

            var hash = ComputeHash(password, salt, options.MemoryKb, options.Iterations, options.Parallelism, options.HashSize);

            return $"{Prefix}v=19$m={options.MemoryKb},t={options.Iterations},p={options.Parallelism}" +
                   $"${ToBase64NoPadding(salt)}${ToBase64NoPadding(hash)}";
        }

        /// <summary>
        /// Checks a password against a stored record. Returns <c>false</c> for a wrong password and for any record that is
        /// malformed or outside the configured bounds (see <see cref="Argon2PasswordHasherOptions"/>); it throws only for
        /// real failures such as out of memory, which must not be mistaken for "wrong password".
        /// </summary>
        public bool Verify(string? password, string? storedHash)
        {
            try
            {
                var options = _options.Value;

                if (password is null || storedHash is null || storedHash.Length > MaxStoredLength(options) ||
                    !storedHash.StartsWith(Prefix, StringComparison.Ordinal))
                {
                    return false;
                }

                // $argon2id$v=19$m=...,t=...,p=...$salt$hash : exactly this shape, no empty segments
                var parts = storedHash.Split('$');

                if (parts.Length != 6 || parts[0].Length != 0 || parts[1] != "argon2id" || parts[2] != "v=19")
                {
                    return false;
                }

                if (ParsePerformance(parts[3]) is not var (memoryKb, iterations, parallelism))
                {
                    return false;
                }

                // Reject out-of-range work factors: too low enables downgrade attacks, too high is a memory/CPU
                // exhaustion vector. The upper bounds follow the configured creation cost unless set explicitly.
                if (memoryKb < options.MinMemoryKbOnVerify || memoryKb > options.EffectiveMaxMemoryKb ||
                    iterations < options.MinIterationsOnVerify || iterations > options.EffectiveMaxIterations ||
                    parallelism < 1 || parallelism > options.EffectiveMaxParallelism ||
                    memoryKb < 8 * parallelism)
                {
                    return false;
                }

                var salt = FromBase64NoPadding(parts[4]);
                var hash = FromBase64NoPadding(parts[5]);

                if (salt.Length < Argon2PasswordHasherOptions.MinSaltSize || salt.Length > options.MaxSaltSizeOnVerify ||
                    hash.Length < Argon2PasswordHasherOptions.MinHashSize || hash.Length > options.MaxHashSizeOnVerify)
                {
                    return false;
                }

                var computed = ComputeHash(password, salt, memoryKb, iterations, parallelism, hash.Length);

                return CryptographicOperations.FixedTimeEquals(computed, hash);
            }
            catch (Exception exception) when (exception is FormatException or ArgumentException)
            {
                // Malformed input is an invalid hash, never an exception to the caller. OutOfMemoryException and the like
                // are deliberately not caught: they say nothing about the password.
                return false;
            }
        }

        private static int MaxStoredLength(Argon2PasswordHasherOptions options)
        {
            static int Base64Length(int bytes) => (bytes + 2) / 3 * 4;

            return 80 + Base64Length(options.MaxSaltSizeOnVerify) + Base64Length(options.MaxHashSizeOnVerify);
        }

        private static byte[] ComputeHash(
            string password, byte[] salt, int memoryKb, int iterations, int parallelism, int hashSize)
        {
            var parameters = new Argon2Parameters.Builder(Argon2Parameters.Argon2id)
                .WithVersion(Argon2Parameters.Version13)
                .WithMemoryAsKB(memoryKb)
                .WithIterations(iterations)
                .WithParallelism(parallelism)
                .WithSalt(salt)
                .Build();

            var generator = new Argon2BytesGenerator();

            generator.Init(parameters);

            // in an array that never moves, so the wipe below removes this copy; the string of the caller stays
            var passwordBytes = SecretBytes.Allocate(Encoding.UTF8.GetByteCount(password));

            Encoding.UTF8.GetBytes(password, passwordBytes);
            var hash = new byte[hashSize];

            try
            {
                generator.GenerateBytes(passwordBytes, hash);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(passwordBytes);
            }

            return hash;
        }

        /// <summary>The three numbers of <c>m=19456,t=2,p=1</c>; null when the part does not have that form.</summary>
        private static (int MemoryKb, int Iterations, int Parallelism)? ParsePerformance(string part)
        {
            var fields = part.Split(',');

            if (fields.Length != 3
                || ParseField(fields[0], "m=") is not int memoryKb
                || ParseField(fields[1], "t=") is not int iterations
                || ParseField(fields[2], "p=") is not int parallelism)
            {
                return null;
            }

            return (memoryKb, iterations, parallelism);
        }

        /// <summary>The number after <paramref name="prefix"/>; null when the field has another prefix or no plain number.</summary>
        private static int? ParseField(string field, string prefix)
        {
            return field.StartsWith(prefix, StringComparison.Ordinal)
                   && int.TryParse(field.AsSpan(prefix.Length), NumberStyles.None, CultureInfo.InvariantCulture, out var value)
                ? value
                : null;
        }

        private static string ToBase64NoPadding(byte[] data)
        {
            return Convert.ToBase64String(data).TrimEnd('=');
        }

        private static byte[] FromBase64NoPadding(string data)
        {
            var padded = (data.Length % 4) switch
            {
                2 => data + "==",
                3 => data + "=",
                _ => data
            };

            return Convert.FromBase64String(padded);
        }
    }
}
