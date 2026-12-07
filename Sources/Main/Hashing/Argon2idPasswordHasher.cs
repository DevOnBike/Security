using System.Security.Cryptography;
using System.Text;
using DevOnBike.Heimdall.Hashing.Abstractions;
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
            var salt = new byte[options.SaltSize];

            _random.Fill(salt);

            var hash = ComputeHash(password, salt, options.MemoryKb, options.Iterations, options.Parallelism, options.HashSize);

            return $"{Prefix}v=19$m={options.MemoryKb},t={options.Iterations},p={options.Parallelism}" +
                   $"${ToBase64NoPadding(salt)}${ToBase64NoPadding(hash)}";
        }

        public bool Verify(string password, string storedHash)
        {
            try
            {
                if (password is null || storedHash is null || !storedHash.StartsWith(Prefix, StringComparison.Ordinal))
                {
                    return false;
                }

                // $argon2id$v=19$m=...,t=...,p=...$salt$hash
                var parts = storedHash.Split('$', StringSplitOptions.RemoveEmptyEntries);

                if (parts.Length != 5 || parts[0] != "argon2id" || parts[1] != "v=19")
                {
                    return false;
                }

                if (!TryParsePerformance(parts[2], out var memoryKb, out var iterations, out var parallelism))
                {
                    return false;
                }

                var options = _options.Value;

                // Reject out-of-range work factors: too low enables downgrade attacks,
                // too high is a memory-exhaustion denial-of-service vector.
                if (memoryKb < options.MinMemoryKbOnVerify || memoryKb > options.MaxMemoryKbOnVerify ||
                    iterations < options.MinIterationsOnVerify || iterations > options.MaxIterationsOnVerify ||
                    parallelism < 1 || parallelism > options.MaxParallelismOnVerify)
                {
                    return false;
                }

                var salt = FromBase64NoPadding(parts[3]);
                var hash = FromBase64NoPadding(parts[4]);

                if (salt.Length < 8 || hash.Length < 16)
                {
                    return false;
                }

                var computed = ComputeHash(password, salt, memoryKb, iterations, parallelism, hash.Length);

                return CryptographicOperations.FixedTimeEquals(computed, hash);
            }
            catch (Exception)
            {
                // Malformed input of any kind is an invalid hash, never an exception to the caller.
                return false;
            }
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

            var passwordBytes = Encoding.UTF8.GetBytes(password);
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

        private static bool TryParsePerformance(string part, out int memoryKb, out int iterations, out int parallelism)
        {
            // m=19456,t=2,p=1
            memoryKb = iterations = parallelism = 0;

            var fields = part.Split(',');

            if (fields.Length != 3)
            {
                return false;
            }

            return TryParseField(fields[0], "m=", out memoryKb)
                   && TryParseField(fields[1], "t=", out iterations)
                   && TryParseField(fields[2], "p=", out parallelism);
        }

        private static bool TryParseField(string field, string prefix, out int value)
        {
            value = 0;

            return field.StartsWith(prefix, StringComparison.Ordinal)
                   && int.TryParse(field.AsSpan(prefix.Length), out value);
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
