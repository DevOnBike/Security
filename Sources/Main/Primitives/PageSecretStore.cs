using DevOnBike.Heimdall.Exceptions;

namespace DevOnBike.Heimdall.Primitives
{
    /// <summary>The secret in pages of the operating system.</summary>
    internal sealed class PageSecretStore : SecretStore
    {
        private readonly SecretPages _pages;
        private SecretProtection _protection;
        private bool _closedAtRest;

        public PageSecretStore(SecretPages pages)
        {
            _pages = pages;
            _protection = pages.Granted;
        }

        public override SecretProtection Protection => _protection;

        public override Span<byte> Bytes => _pages.Bytes;

        public override nint Address => _pages.Address;

        public override void Seal(bool noAccessAtRest)
        {
            if (noAccessAtRest)
            {
                // Where a page without access does not keep its lock, the lock goes back first, while the pages still
                // have access: nothing is measured about a page that is unlocked after its access is gone.
                if (!SecretPages.KeepsItsLockWithoutAccess)
                {
                    _pages.Unlock();
                    _protection &= ~SecretProtection.LockedInMemory;
                }

                if (_pages.SetAccess(PageAccess.None))
                {
                    _closedAtRest = true;
                    _protection |= SecretProtection.NoAccessAtRest;

                    return;
                }

                // The system refused: the secret stays readable, and gets its lock back if the system gives it again.
                if (!SecretPages.KeepsItsLockWithoutAccess && _pages.Lock())
                {
                    _protection |= SecretProtection.LockedInMemory;
                }
            }

            // Nobody writes a secret after its creation.
            SecretProtectionException.ThrowIfWriteAccessStays(!_pages.SetAccess(PageAccess.Read));
        }

        public override void Open()
        {
            SecretProtectionException.ThrowIfNoAccess(_closedAtRest && !_pages.SetAccess(PageAccess.Read));
        }

        public override void Close()
        {
            if (!_closedAtRest)
            {
                return;
            }

            // A refusal leaves the pages readable, and Protection says so until a later Close succeeds.
            _protection = _pages.SetAccess(PageAccess.None)
                ? _protection | SecretProtection.NoAccessAtRest
                : _protection & ~SecretProtection.NoAccessAtRest;
        }

        public override void Dispose()
        {
            _pages.Dispose();
        }
    }
}
