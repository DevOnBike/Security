using System.Globalization;
using System.Security.Cryptography;
using DevOnBike.Heimdall.Exceptions;
using DevOnBike.Heimdall.Hashing.Abstractions;
using DevOnBike.Heimdall.Randomization;
using Microsoft.Extensions.Options;

namespace DevOnBike.Heimdall.Hashing
{
    /// <summary>
    /// Password hashing and verification using PBKDF2 (NIST SP 800-132),
    /// with defaults aligned to the OWASP Password Storage Cheat Sheet
    /// (600 000 iterations of PBKDF2-HMAC-SHA256, 32-byte random salt).
    /// Note: OWASP's first choice for new systems is Argon2id — see
    /// <see cref="Argon2idPasswordHasher"/>, which carries the "recommended" marker.
    /// PBKDF2 remains the appropriate choice when FIPS-140 compliance matters.
    /// </summary>
    public class Pbkdf2PasswordHasher : IPasswordHasher
    {
        private readonly IOptions<PasswordHasherOptions> _options;
        private readonly IRandom _random;

        private readonly HashAlgorithmName _hashAlgorithm;

        public Pbkdf2PasswordHasher(
            IOptions<PasswordHasherOptions> options,
            HashAlgorithmName hashAlgorithm,
            IRandom random)
        {
            ArgumentNullException.ThrowIfNull(options);
            ArgumentNullException.ThrowIfNull(random);

            var value = options.Value ?? throw new ArgumentException("The options have no value.", nameof(options));

            value.Validate();

            _options = options;
            _hashAlgorithm = hashAlgorithm;
            _random = random;

            _ = PhcAlgorithmId(); // fail now, not at the first Hash, for an algorithm without a PHC identifier
        }

        public Pbkdf2PasswordHasher(IRandom random)
            : this(Options.Create(PasswordHasherOptions.Default), HashAlgorithmName.SHA256, random)
        {
        }

        public string Hash(string password)
        {
            var options = _options.Value;

            options.Validate(); // the options object is mutable: a later change must not create records Verify refuses

            var salt = new byte[options.SaltSize];
            _random.Fill(salt);

            var hash = Rfc2898DeriveBytes.Pbkdf2(
                password,
                salt,
                options.Iterations,
                _hashAlgorithm,
                options.HashSize);

            // Standard PHC string format: $pbkdf2-sha256$i=600000$<salt>$<hash>
            // (Base64 without padding), interoperable with passlib and other stacks.
            return $"${PhcAlgorithmId()}$i={options.Iterations}" +
                   $"${ToBase64NoPadding(salt)}${ToBase64NoPadding(hash)}";
        }

        /// <summary>
        /// Checks a password against a stored record. Returns <c>false</c> for a wrong password and for any record that
        /// is malformed or outside the configured bounds; it throws only for real failures (for example out of memory),
        /// which must not be mistaken for "wrong password".
        /// </summary>
        public bool Verify(string? password, string? storedHash)
        {
            try
            {
                if (password is null || string.IsNullOrEmpty(storedHash) || storedHash.Length > MaxStoredLength())
                {
                    return false;
                }

                var parsed = storedHash[0] == '$'
                    ? ParsePhc(storedHash)
                    : ParseLegacy(storedHash); // pre-PHC records: ITERATIONS;SALT;HASH

                if (parsed is not var (iterations, salt, hash))
                {
                    return false;
                }

                var options = _options.Value;

                // Reject out-of-range work factors: too low enables downgrade attacks
                // on tampered records, too high is a denial-of-service vector.
                if (iterations < options.MinIterationsOnVerify || iterations > options.MaxIterationsOnVerify)
                {
                    return false;
                }

                // Sanity-check lengths so a corrupted record cannot request
                // a degenerate (empty salt/hash) verification.
                if (salt.Length < PasswordHasherOptions.MinSaltSize || salt.Length > options.MaxSaltSizeOnVerify ||
                    hash.Length < PasswordHasherOptions.MinHashSize || hash.Length > options.MaxHashSizeOnVerify)
                {
                    return false;
                }

                // Re-hash the password attempt using the *exact same* parameters,
                // then compare in constant time to prevent timing attacks.
                var hashToVerify = Rfc2898DeriveBytes.Pbkdf2(
                    password,
                    salt,
                    iterations,
                    _hashAlgorithm,
                    hash.Length);

                return CryptographicOperations.FixedTimeEquals(hashToVerify, hash);
            }
            catch (Exception exception) when (exception is FormatException or ArgumentException)
            {
                // A parse failure (invalid Base64, malformed record) means an invalid hash. OutOfMemoryException and the like
                // are not caught: they are not a verdict on the password.
                return false;
            }
        }

        /// <summary>Upper bound for the length of a record with the largest salt and hash the options allow.</summary>
        private int MaxStoredLength()
        {
            var options = _options.Value;

            static int Base64Length(int bytes) => (bytes + 2) / 3 * 4;

            return 64 + Base64Length(options.MaxSaltSizeOnVerify) + Base64Length(options.MaxHashSizeOnVerify);
        }

        private (int Iterations, byte[] Salt, byte[] Hash)? ParsePhc(string storedHash)
        {
            // $pbkdf2-sha256$i=600000$<salt>$<hash>
            var parts = storedHash.Split('$');

            if (parts.Length != 5 || parts[0].Length != 0)
            {
                return null;
            }

            if (!string.Equals(parts[1], PhcAlgorithmId(), StringComparison.Ordinal))
            {
                return null; // record was produced with a different PRF
            }

            if (!parts[2].StartsWith("i=", StringComparison.Ordinal) ||
                !int.TryParse(parts[2].AsSpan(2), NumberStyles.None, CultureInfo.InvariantCulture, out var iterations))
            {
                return null;
            }

            return (iterations, FromBase64NoPadding(parts[3]), FromBase64NoPadding(parts[4]));
        }

        private (int Iterations, byte[] Salt, byte[] Hash)? ParseLegacy(string storedHash)
        {
            var parts = storedHash.Split(_options.Value.Delimiter);

            if (parts.Length != 3 || !int.TryParse(parts[0], NumberStyles.None, CultureInfo.InvariantCulture, out var iterations))
            {
                return null;
            }

            return (iterations, Convert.FromBase64String(parts[1]), Convert.FromBase64String(parts[2]));
        }

        private string PhcAlgorithmId()
        {
            // PHC convention: bare "pbkdf2" means HMAC-SHA1.
            if (_hashAlgorithm == HashAlgorithmName.SHA256) return "pbkdf2-sha256";
            if (_hashAlgorithm == HashAlgorithmName.SHA512) return "pbkdf2-sha512";
            if (_hashAlgorithm == HashAlgorithmName.SHA384) return "pbkdf2-sha384";
            if (_hashAlgorithm == HashAlgorithmName.SHA1) return "pbkdf2";

            throw UnsupportedAlgorithmException.PasswordHash(_hashAlgorithm.Name);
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
                _ => data,
            };

            return Convert.FromBase64String(padded);
        }
    }
}