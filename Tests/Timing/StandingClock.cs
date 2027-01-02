using DevOnBike.Heimdall.Timing;

namespace DevOnBike.Security.Tests.Timing
{
    /// <summary>A clock that stands still, and counts how often it is read.</summary>
    public sealed class StandingClock(DateTimeOffset now) : IClock
    {
        public int Reads { get; private set; }

        public DateTimeOffset Now
        {
            get
            {
                Reads++;

                return now;
            }
        }
    }
}
