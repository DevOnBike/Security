namespace DevOnBike.Security.Tests
{
    /// <summary>
    /// For test classes that measure time or depend on a timer: a deadline, a limit on how long a call runs, a real
    /// socket. xUnit runs the classes of this collection one after the other and not together with any other class, so
    /// the tests that run beside them on a small machine cannot use up the threads that a timer needs. Put
    /// <c>[Collection(TimingSensitiveCollection.Name)]</c> on such a class.
    /// </summary>
    [CollectionDefinition(Name, DisableParallelization = true)]
    public sealed class TimingSensitiveCollection
    {
        public const string Name = "Timing sensitive";
    }
}
