using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;

namespace DevOnBike.Heimdall.Exceptions
{
    /// <summary>
    /// A ciphertext, a stream or an envelope does not decrypt: it was changed, it is not complete, or it is for another key. The
    /// library found the defect itself.
    /// <para>
    /// It does not cover every refused ciphertext. Where the platform decrypts (the <c>Microsoft...</c> classes, and the payload
    /// of the hybrid schemes), a wrong authentication tag is the <see cref="AuthenticationTagMismatchException"/> of the platform;
    /// <see cref="CryptographicException"/> is the base type of both. <c>BouncyCastleChaCha20Poly1305</c>,
    /// <c>BouncyCastleXChaCha20Poly1305</c> and <c>BouncyCastleAesKeyWrap</c> let the exception of Bouncy Castle through
    /// (<see cref="Org.BouncyCastle.Crypto.InvalidCipherTextException"/>), which is not a <see cref="CryptographicException"/>.
    /// A ciphertext that is too short for its nonce and its tag is an <see cref="ArgumentException"/>.
    /// </para>
    /// </summary>
    public sealed class InvalidCiphertextException : CryptographicException
    {
        private InvalidCiphertextException(string message, Exception? cause = null) : base(message, cause)
        {
        }

        internal static InvalidCiphertextException TagMismatch(Exception cause)
        {
            return new("Authentication tag mismatch.", cause);
        }

        internal static void ThrowIfStreamIsTruncated([DoesNotReturnIf(true)] bool truncated)
        {
            if (truncated)
            {
                throw new InvalidCiphertextException("Truncated stream: incomplete final chunk.");
            }
        }

        internal static void ThrowIfNoPayload([DoesNotReturnIf(true)] bool missing)
        {
            if (missing)
            {
                throw new InvalidCiphertextException("The payload of the ciphertext is missing.");
            }
        }

        internal static void ThrowIfShorterThanTag([DoesNotReturnIf(true)] bool shorter)
        {
            if (shorter)
            {
                throw new InvalidCiphertextException("Ciphertext is shorter than the authentication tag.");
            }
        }

        internal static void ThrowIfNoEncryptedData([DoesNotReturnIf(true)] bool missing)
        {
            if (missing)
            {
                throw new InvalidCiphertextException("The encrypted data of the envelope is missing.");
            }
        }

        internal static void ThrowIfNoClassicalEncapsulation([DoesNotReturnIf(true)] bool missing)
        {
            if (missing)
            {
                throw new InvalidCiphertextException("The classical encapsulation of the ciphertext is missing.");
            }
        }

        internal static InvalidCiphertextException EncapsulationOfAnotherType()
        {
            return new("The classical encapsulation of the ciphertext is a key of another type than the recipient's key.");
        }

        internal static InvalidCiphertextException EncapsulationNotUsable(Exception cause)
        {
            return new("The classical encapsulation of the ciphertext is not a usable public key.", cause);
        }

        internal static InvalidCiphertextException NoRecipient()
        {
            return new("The envelope has no ML-KEM recipient for the given certificate.");
        }
    }
}
