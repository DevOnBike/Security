namespace DevOnBike.Heimdall.Cryptography.Abstractions
{
    /// <summary>
    /// Format-preserving encryption: the encrypted text has the length and the alphabet of the original, so it fits
    /// the field the original came from. The implementations, <see cref="FormatPreservingEncryption.CreditCardFpe"/>
    /// (digits) and <see cref="FormatPreservingEncryption.EmailFpe"/> (the local part of an address), use FF1
    /// (NIST SP 800-38G); each holds its key.
    /// <para>
    /// FF1 is deterministic: the same key, tweak and text always give the same result, so equal values stay
    /// recognisable as equal. It is not authenticated: <see cref="Decrypt"/> returns some text for any input of the
    /// right form, also for a value that was altered or was never encrypted.
    /// </para>
    /// <para>
    /// The text must be long enough for a domain of 1 000 000 values (radix^length; 6 characters for digits).
    /// Shorter text raises <see cref="ArgumentException"/>.
    /// </para>
    /// </summary>
    public interface IFormatPreservingEncryption
    {
        /// <summary>Encrypts <paramref name="text"/> and returns text of the same length and alphabet.</summary>
        string Encrypt(string text);

        /// <summary>Reverses <see cref="Encrypt"/>. It cannot tell whether <paramref name="encrypted"/> is genuine.</summary>
        string Decrypt(string encrypted);
    }
}

