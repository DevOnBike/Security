namespace DevOnBike.Heimdall.Analyzers
{
    /// <summary>What one reference to a local does with the disposable object in it (<see cref="DisposableWithoutOwnerAnalyzer"/>).</summary>
    internal enum DisposableUse
    {
        /// <summary>It reads the object, and the local still has to release it.</summary>
        Borrows,

        /// <summary>A <c>using</c> holds the object.</summary>
        Holds,

        /// <summary>It calls <c>Dispose</c>.</summary>
        Releases,

        /// <summary>The object gets another owner: the caller, a member, a constructor, a collection, another local.</summary>
        GivesAway,

        /// <summary>A lambda or a local function uses the object. When that runs is not known here.</summary>
        IsInAnotherFunction
    }
}
