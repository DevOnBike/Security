using System.Runtime.InteropServices;

namespace DevOnBike.Security.Tests
{
    /// <summary><c>MEMORY_BASIC_INFORMATION</c> of Windows on 64 bits, for <c>VirtualQuery</c>.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal struct MemoryBasicInformation
    {
        public nint BaseAddress;
        public nint AllocationBase;
        public uint AllocationProtect;
        public ushort PartitionId;
        public nuint RegionSize;
        public uint State;
        public uint Protect;
        public uint Type;
    }
}
