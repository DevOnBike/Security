# Hashing — current standards and recommendations

## Digest hashing
NIST-approved hash families are **SHA-2** (FIPS 180-4) and **SHA-3** (FIPS 202).
For new applications SHA-256 or SHA3-256 are the recommended starting points;
MD5 and SHA-1 must not be used for any security purpose.

Implementations in this folder: `Sha256` (SHA2-256), `Sha3256` (pure .NET, OS-dependent),
`BouncyCastleSha3256`, and `Sha3256Facade` which picks a working SHA3-256 implementation
for the current platform.

## Password hashing
Follow the [OWASP Password Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html)
and NIST SP 800-63B:

1. **Preferred algorithm order:** Argon2id → scrypt / bcrypt → PBKDF2.
   PBKDF2 remains appropriate where FIPS-140 compliance or built-in framework support
   is required — that is what `Pbkdf2PasswordHasher` provides.
2. **Work factor for PBKDF2-HMAC-SHA256: 600 000 iterations** (OWASP recommendation;
   NIST SP 800-132's floor of 1 000 is a legacy minimum, not a target).
   `PasswordHasherOptions.Iterations` defaults to 600 000.
3. **Unique random salt per password**, at least 16 bytes (we default to 32).
4. **Store hash + salt + parameters together** so verification can replay them; when
   parameters change, verify with the stored ones and re-hash on successful login.
5. **Validate stored parameters on verify.** `Pbkdf2PasswordHasher.Verify` rejects
   iteration counts outside `[MinIterationsOnVerify, MaxIterationsOnVerify]` to block
   downgrade attacks and denial of service through tampered records, and uses a
   constant-time comparison for the final check.
