namespace DevOnBike.Security.Tests
{
    /// <summary>
    /// A test that macOS cannot run. There the test is reported as skipped, with the reason, and never as passed: a test
    /// that returns early reports "passed" and proves nothing. Give the reason as a full sentence; it is what the report
    /// of a macOS run shows.
    /// </summary>
    [AttributeUsage(AttributeTargets.Method)]
    public sealed class NotOnMacOsFactAttribute : FactAttribute
    {
        public NotOnMacOsFactAttribute(string reason)
        {
            if (string.IsNullOrWhiteSpace(reason))
            {
                throw new ArgumentException("State why macOS cannot run the test.", nameof(reason));
            }

            if (OperatingSystem.IsMacOS())
            {
                Skip = reason;
            }
        }
    }
}
