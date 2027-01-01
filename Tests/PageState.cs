namespace DevOnBike.Security.Tests
{
    /// <summary>What the operating system says about one page.</summary>
    internal enum PageState
    {
        /// <summary>Not a part of any mapping.</summary>
        NotMapped,

        /// <summary>Address space without memory behind it (Windows: reserved and not committed).</summary>
        Reserved,

        NoAccess,
        ReadOnly,
        ReadWrite,
        Other
    }
}
