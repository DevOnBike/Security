using DevOnBike.Heimdall.FormatPreservingEncryption;
using Microsoft.AspNetCore.DataProtection;

namespace DevOnBike.Security.Tests.FormatPreservingEncryption
{
    /// <summary>A subclass that raises the limit of the length, as a caller with longer stored values does.</summary>
    internal sealed class LongLocalPartEmailFpe(Secret key) : EmailFpe(key)
    {
        protected override int MaxLength => 400;
    }
}
