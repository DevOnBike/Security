using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;
using DevOnBike.Heimdall.Certificates;

namespace DevOnBike.Heimdall.Exceptions
{
    /// <summary>
    /// A PFX file cannot be read: the password is wrong, or the file is damaged, exceeds a limit that protects the reader, has no
    /// MAC, or does not hold exactly one private key with its certificate. A wrong password and a changed file give the same
    /// error, because nothing in the file tells them apart.
    /// <para>It is a <see cref="CryptographicException"/>, the type that the platform raises for such a file.</para>
    /// </summary>
    public sealed class InvalidPfxException : CryptographicException
    {
        private InvalidPfxException(string message, Exception? cause = null) : base(message, cause)
        {
        }

        internal static void ThrowIfTooLong([DoesNotReturnIf(true)] bool tooLong)
        {
            if (tooLong)
            {
                throw new InvalidPfxException($"The PFX file is longer than {PfxLimits.MaxFileLength} bytes.");
            }
        }

        internal static InvalidPfxException Damaged(Exception cause)
        {
            return new("The PFX file is damaged: its structure could not be read.", cause);
        }

        internal static void ThrowIfDamaged([DoesNotReturnIf(true)] bool damaged)
        {
            if (damaged)
            {
                throw new InvalidPfxException("The PFX file is damaged: its structure could not be read.");
            }
        }

        internal static void ThrowIfNoMac([DoesNotReturnIf(true)] bool missing)
        {
            if (missing)
            {
                throw new InvalidPfxException("The PFX file has no MAC, so nobody can tell whether it was changed.");
            }
        }

        internal static void ThrowIfMacIsWrong([DoesNotReturnIf(true)] bool wrong)
        {
            if (wrong)
            {
                throw new InvalidPfxException("The password is wrong, or the PFX file was changed.");
            }
        }

        internal static void ThrowIfDecryptionFailed([DoesNotReturnIf(true)] bool failed)
        {
            if (failed)
            {
                throw new InvalidPfxException("An encrypted part of the PFX file does not decrypt.");
            }
        }

        internal static void ThrowIfIterationsAreOutOfRange([DoesNotReturnIf(true)] bool outOfRange)
        {
            if (outOfRange)
            {
                throw new InvalidPfxException($"The PFX file states an iteration count that is not between 1 and {PfxLimits.MaxIterations}.");
            }
        }

        internal static void ThrowIfTooManyRounds([DoesNotReturnIf(true)] bool tooMany)
        {
            if (tooMany)
            {
                throw new InvalidPfxException("The iteration counts of the PFX file are too large together.");
            }
        }

        internal static void ThrowIfSaltIsTooLong([DoesNotReturnIf(true)] bool tooLong)
        {
            if (tooLong)
            {
                throw new InvalidPfxException($"The PFX file has a salt of more than {PfxLimits.MaxSaltLength} bytes.");
            }
        }

        internal static void ThrowIfTooManyParts([DoesNotReturnIf(true)] bool tooMany)
        {
            if (tooMany)
            {
                throw new InvalidPfxException($"The PFX file has more than {PfxLimits.MaxParts} parts.");
            }
        }

        internal static void ThrowIfTooManyCertificates([DoesNotReturnIf(true)] bool tooMany)
        {
            if (tooMany)
            {
                throw new InvalidPfxException($"The PFX file has more than {PfxLimits.MaxCertificates} certificates.");
            }
        }

        internal static InvalidPfxException NoPrivateKey()
        {
            return new("The PFX file has no private key.");
        }

        internal static void ThrowIfSecondPrivateKey([DoesNotReturnIf(true)] bool second)
        {
            if (second)
            {
                throw new InvalidPfxException("The PFX file has more than one private key. Keep one key in the file.");
            }
        }

        internal static InvalidPfxException NoCertificateForTheKey()
        {
            return new("The PFX file has no certificate for its private key, or does not say which one it is.");
        }

        internal static InvalidPfxException NestedContents()
        {
            return new("The PFX file has contents inside its contents (a SafeContents bag), which this library does not read.");
        }

        internal static InvalidPfxException DamagedCertificate(Exception cause)
        {
            return new("A certificate in the PFX file could not be read.", cause);
        }
    }
}
