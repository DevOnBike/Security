namespace DevOnBike.Security.Tests
{
    /// <summary>
    /// A test that needs an algorithm of the platform. Where the platform does not have it, the test is reported as
    /// skipped, with the reason, and never as passed: a test that returns early reports "passed" and proves nothing.
    /// </summary>
    [AttributeUsage(AttributeTargets.Method)]
    public sealed class RequiresPlatformFactAttribute : FactAttribute
    {
        public RequiresPlatformFactAttribute(PlatformFeature feature)
        {
            if (!PlatformSupport.Has(feature))
            {
                Skip = $"The cryptography library of this machine, or this target framework, has no {feature}: the tests for it did not run here.";
            }
        }
    }
}
