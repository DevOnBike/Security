using System.Security.Cryptography;
using DevOnBike.Heimdall.Cryptography.Contracts;
using DevOnBike.Heimdall.Primitives;
using Microsoft.AspNetCore.DataProtection;

namespace DevOnBike.Heimdall.Cryptography
{
    /// <summary>Opens an <see cref="ISecret"/> as a private key object, for the time of one operation.</summary>
    internal static class PrivateKeyFromSecret
    {
        /// <summary>
        /// The key is in a buffer that never moves. The caller disposes the result, and that wipes the buffer. The
        /// algorithm name is empty: a secret has none, and no class of the library reads it.
        /// </summary>
        public static AsymmetricPrivateKey Open(ISecret secret)
        {
            var content = SecretBytes.Allocate(secret.Length);

            try
            {
                secret.Fill(content);

                return AsymmetricPrivateKey.Create(string.Empty, content);
            }
            catch
            {
                CryptographicOperations.ZeroMemory(content);

                throw;
            }
        }
    }
}
