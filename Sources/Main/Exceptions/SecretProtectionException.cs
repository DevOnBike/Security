using System.Diagnostics.CodeAnalysis;
using DevOnBike.Heimdall.Primitives;

namespace DevOnBike.Heimdall.Exceptions
{
    /// <summary>
    /// The operating system did not give a protection that <see cref="SecretVaultOptions.Required"/> demands for the master key of
    /// a vault, or it refused to open the pages of that key.
    /// <para>It is an <see cref="InvalidOperationException"/>, so a <c>catch</c> of that type still gets it.</para>
    /// </summary>
    public sealed class SecretProtectionException : InvalidOperationException
    {
        private SecretProtectionException(string message) : base(message)
        {
        }

        internal static void ThrowIfWriteAccessStays([DoesNotReturnIf(true)] bool refused)
        {
            if (refused)
            {
                throw new SecretProtectionException("The operating system refused to take the write access to the pages of the secret away.");
            }
        }

        internal static void ThrowIfNoAccess([DoesNotReturnIf(true)] bool refused)
        {
            if (refused)
            {
                throw new SecretProtectionException("The operating system refused to give access to the pages of the secret.");
            }
        }

        internal static void ThrowIfMissing(SecretProtection missing)
        {
            if (missing != SecretProtection.None)
            {
                throw new SecretProtectionException("The operating system did not give a protection that the options require: " + missing.ToString() + ".");
            }
        }
    }
}
