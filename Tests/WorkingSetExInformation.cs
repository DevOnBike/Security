using System.Runtime.InteropServices;

namespace DevOnBike.Security.Tests
{
    /// <summary><c>PSAPI_WORKING_SET_EX_INFORMATION</c> of Windows, for <c>QueryWorkingSetEx</c>.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal struct WorkingSetExInformation
    {
        public nint VirtualAddress;
        public nuint Attributes;
    }
}
