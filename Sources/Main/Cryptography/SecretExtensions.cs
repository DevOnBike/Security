using System.Diagnostics.CodeAnalysis;
using System.Runtime.CompilerServices;
using DevOnBike.Heimdall.Primitives;

// ReSharper disable once CheckNamespace
namespace Microsoft.AspNetCore.DataProtection
// ReSharper restore CheckNamespace
{
    public static class SecretExtensions
    {
        public static bool IsNullOrEmpty([NotNullWhen(false)] this ISecret? secret)
        {
            return secret is null || secret.Length < 1;
        }

        /// <summary>
        /// Copies the secret into a new array. The array is the caller's to wipe
        /// (<see cref="System.Security.Cryptography.CryptographicOperations.ZeroMemory"/>, or wrap it in
        /// <see cref="SafeByteArray"/>); it is allocated where the garbage collector never moves it, so
        /// that wipe does not leave an earlier copy of the array behind. Prefer <see cref="Fill"/> into a buffer of
        /// <see cref="SafeByteArray.Create(int)"/>, which is wiped by a <c>using</c>. Such an
        /// allocation costs more than an ordinary one and counts toward a full collection; code that reads a secret at a
        /// high rate keeps one buffer and fills it again.
        /// </summary>
        public static byte[] GetBytes(this ISecret secret)
        {
            var secretBytes = SecretBytes.Allocate(secret.Length);
            
            secret.WriteSecretIntoBuffer(new ArraySegment<byte>(secretBytes));

            return secretBytes;
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public static void Fill(this ISecret secret, byte[] bytes)
        {
            secret.WriteSecretIntoBuffer(new ArraySegment<byte>(bytes));
        }
    }
}
