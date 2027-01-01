namespace DevOnBike.Security.Tests
{
    /// <summary>
    /// A test that needs a facility of the operating system. Where the system does not have it, the test is reported as
    /// skipped, with the reason, and never as passed.
    /// </summary>
    [AttributeUsage(AttributeTargets.Method)]
    public sealed class RequiresSystemFactAttribute : FactAttribute
    {
        public RequiresSystemFactAttribute(SystemFeature feature)
        {
            var possible = feature switch
            {
                SystemFeature.PageState => SecretPagesProbe.CanAskTheSystem,
                SystemFeature.FullDump => ProcessDump.IsPossible,
                SystemFeature.MemoryLockOnLinux => SecretPagesProbe.LinuxGivesAMemoryLock(),
                _ => false
            };

            if (!possible)
            {
                Skip = feature switch
                {
                    SystemFeature.PageState => "The tests have no way to ask this operating system for the state of a page: nothing here shows what the pages of a protected secret are between two reads.",
                    SystemFeature.FullDump => "The tests have no way to write a full dump of their own process on this operating system: nothing here shows what a dump holds.",
                    _ => "This is not Linux, or the system locks no page for this process (its limit on locked memory): nothing here shows that a secret at rest keeps its lock."
                };
            }
        }
    }
}
