namespace DevOnBike.Heimdall.Hashing.Abstractions
{
    /// <summary>
    /// Password hasher: a deliberately slow, salted function for storing passwords. The record it returns carries
    /// the algorithm, the cost parameters and the salt, so that record alone is what you store.
    /// <para>
    /// Implementations: <see cref="Argon2idPasswordHasher"/> (RFC 9106; the recommended one) and
    /// <see cref="Pbkdf2PasswordHasher"/> (NIST SP 800-132; for environments that need a FIPS-approved function).
    /// Both write PHC strings such as <c>$argon2id$v=19$m=19456,t=2,p=1$salt$hash</c>. A record of one class is not
    /// verified by the other: <see cref="Verify"/> returns <c>false</c> for it.
    /// </para>
    /// </summary>
    public interface IPasswordHasher
    {
        /// <summary>
        /// Hashes a password with a randomly generated salt and the cost the options of the implementation set.
        /// </summary>
        /// <param name="password">The password to hash.</param>
        /// <returns>A formatted string containing the hash and all parameters needed for verification.</returns>
        string Hash(string password);

        /// <summary>
        /// Verifies a password attempt against a stored hash string. A record that is malformed, of another
        /// algorithm, or whose cost lies outside the bounds of the options (too low: a downgraded record; too high:
        /// a denial of service) gives <c>false</c>, not an exception. The digests are compared in constant time.
        /// </summary>
        /// <param name="password">The password attempt.</param>
        /// <param name="storedHash">The formatted hash string from storage.</param>
        /// <returns>True if the password is correct, otherwise false.</returns>
        public bool Verify(string? password, string? storedHash);
    }    
}

