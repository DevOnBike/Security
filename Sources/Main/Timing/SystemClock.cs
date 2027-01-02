namespace DevOnBike.Heimdall.Timing
{
    /// <summary>
    /// The clock of the operating system in UTC, or the clock of a <see cref="TimeProvider"/>. Safe for use from several threads.
    /// <para>
    /// With <c>services.AddSingleton&lt;IClock, SystemClock&gt;()</c> the container of .NET takes the <see cref="TimeProvider"/>
    /// that the application registered, and the clock of the system when there is none.
    /// </para>
    /// </summary>
    public sealed class SystemClock : IClock
    {
        private readonly TimeProvider _timeProvider;

        /// <summary>The clock of the operating system.</summary>
        public SystemClock() : this(TimeProvider.System)
        {
        }

        /// <param name="timeProvider">Gives the time, for example a <c>FakeTimeProvider</c> in a test.</param>
        public SystemClock(TimeProvider timeProvider)
        {
            ArgumentNullException.ThrowIfNull(timeProvider);

            _timeProvider = timeProvider;
        }

        /// <inheritdoc />
        public DateTimeOffset Now => _timeProvider.GetUtcNow();
    }
}
