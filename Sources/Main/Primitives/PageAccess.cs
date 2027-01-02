namespace DevOnBike.Heimdall.Primitives
{
    /// <summary>What code of the process may do with the pages of a secret.</summary>
    internal enum PageAccess
    {
        None,
        Read,
        ReadWrite,
    }
}
