# Protected secret: architecture and plan

Status on 2027-01-01: stage 1 is on branch `cra-file` (commit `05d9712` and the corrections after it); it is not merged
and not released. Stages 2 to 6 are not started. The origin is the owner's
architecture note of 2027-01-01 on key material in process memory, and the study of the same day whose level 1 is in
the library already (`SafeByteArray.Create`, `SecretBytes`, the compiler rule `HMD006`).

## Goal

An application can keep a key for as long as it needs it, in memory that the runtime does not manage: outside the
managed heap, between two pages without access, locked in physical memory where the system allows it, and without
access for any code between two uses. The holder is an `ISecret`, so every primitive of the library takes it as a key
with no change of an interface. The holder reports what the operating system gave; it does not promise what it could
not get.

Before this, the library had no holder for a key that lives longer than one call. A caller used `Secret` of ASP.NET
Core Data Protection, or an array. `Secret` protects its bytes with `CryptProtectMemory` on Windows; on other systems
it keeps the plain bytes in one native allocation, with no lock and no page protection (read in its source on
2027-01-01).

## Threat model

Assets: symmetric keys, private key encodings, passwords and seeds that an application holds between two operations.

| Who | Can do | Does this design stop it |
|---|---|---|
| A defect of the process that reads memory it must not read (an over-read of a neighbour buffer, a leaked heap range) | Read the bytes of a live object | Yes at rest: the pages have no access, and the pages around them have none. No during a use. |
| A dump of the process (a crash dump, `dotnet-dump`, a support tool) | Copy all readable memory to a file | Yes for a secret at rest with no access: measured, see below. No for a secret that is readable at rest. |
| The page file or the swap space | Hold a page after the process ended | Where the lock succeeded (`LockedInMemory`). On Windows and macOS not together with "no access at rest", and on every system only up to its limit on locked memory. |
| The garbage collector | Leave an earlier copy of a moved object behind | Yes: the pages are not on the managed heap. |
| An object that is never disposed | Keep the secret until the process ends | The finalizer of the page handle wipes and frees the pages. |
| Code that runs in the process (a hostile dependency, injected code) | Call `Expose`, change the protection of a page, read during a use | No. |
| A debugger, or a process that may trace this one | Read any page through the system | No. Measured on Linux: `/proc/self/mem` reads a page without access. |
| The administrator or the kernel, a cold boot, a hypervisor | Read physical memory | No. |
| The path of the secret into the holder (`string`, configuration, a deserializer) | Leave copies that the holder never saw | No. `Create` with a delegate lets the caller decode or decrypt straight into the pages. |
| The primitive that uses the key | Copy the key into its own object (`AesGcm`, a Bouncy Castle parameter) | No. The copy of this library is wiped after the call; the copies of the platform and of Bouncy Castle are not reachable. |

A key that must never be in the memory of the process needs a key store of the system or a hardware module. That is
not this work.

No input of this class comes from outside: the caller gives the length and the bytes. So there is no parser here and
no hostile-input corpus; the risks are memory errors in the two files that work with addresses, and a wrong statement
of what was achieved.

## What was measured

Probe programs of 2027-01-01, .NET 10.0.16 and 11.0.1, x64. Windows 11 (build 26300) and two Linux containers on the
Linux kernel of Docker Desktop: `mcr.microsoft.com/dotnet/sdk:11.0-alpine` (musl) and `mcr.microsoft.com/dotnet/sdk:11.0`
(Ubuntu 26.04, GNU C library), with the same results in both. Builds ran on the machine at the same time, so the times
are approximate. macOS was not measured.

| Question | Windows | Linux |
|---|---|---|
| Reference code of the owner's note, default options | 0 secrets: `VirtualLock` fails with error 998 | 0 secrets: `mlock` fails with error 12 |
| Cause | The code locks a page that has no access yet | The same |
| State of a page at rest | `VirtualQuery`: `PAGE_NOACCESS`; `ReadProcessMemory` on the own process fails | `/proc/self/maps`: `---p` |
| State of a page inside `Expose` | `PAGE_READONLY`; `ReadProcessMemory` succeeds | `r--p` |
| Is the lock still there when the page has no access | No: `VirtualUnlock` fails with `ERROR_NOT_LOCKED` (158), and the locked bit of `QueryWorkingSetEx` is 0 after the next read | Yes: `smaps` shows `lo` and `Locked: 4 kB` |
| Full dump of the process, secret with no access at rest | Not in the dump (`MiniDumpWriteDump`, full memory) | Not in the dump (`createdump --full`) |
| Full dump, secret readable at rest | In the dump | In the dump, also with the mark `MADV_DONTDUMP` (`dd` in `smaps`): `createdump` does not obey it |
| Full dump, control in a pinned array | In the dump | In the dump |
| A debugger-style read at rest | `ReadProcessMemory` fails while the page has no access; a debugger can change the protection first (not measured) | `/proc/self/mem` reads the secret |
| Secrets in one process, no access at rest | 30 000, no failure | 30 000, no failure (`vm.max_map_count` of the container is 262 144) |
| Secrets that got a lock, readable at rest | 44 of 20 000 (default working set of the process) | 30 000 of 30 000 without a limit; 13 of 30 000 with a limit of 64 KB and without `CAP_IPC_LOCK` |
| One `Expose` with an empty reader, no access at rest | about 1500 ns | about 700 ns |
| The same, readable at rest | about 25 ns | about 40 ns |
| The library name `libc` | Not applicable | Resolves with musl and with the GNU C library |

Not measured: a core dump that the Linux kernel writes (the one case that `MADV_DONTDUMP` is for); a dump of Windows
Error Reporting; whether macOS keeps the lock of a page without access; a hibernation file; a page size other than
4 KB; Arm64; Native AOT; the fault itself when code touches a page without access (the tests ask the system for the
state of the pages and do not cause the fault).

## Design

### Layout of one secret

```
 lower addresses                                                        higher addresses
+------------------+-----------------------------------------------+------------------+
| page, no access  | data pages                          | secret  | page, no access  |
+------------------+-----------------------------------------------+------------------+
                   ^ data                                ^ address   ^ address + length
```

- The object reserves the whole range without access and gives access to the data pages only. On Windows the two
  outer pages are reserved and not committed.
- The secret ends at the last byte of the data pages (as `sodium_malloc` does), so the first byte after the secret is
  in a page without access. Before the start of the secret that holds only when the secret fills its pages.
- One secret takes `ceil(length / page size)` data pages and two or three mappings.

### Life of a secret

1. `Create` gets the pages with write access, locks them (a page without access cannot be locked), and on Linux marks
   them `MADV_DONTDUMP`.
2. The caller's delegate writes the secret into its final place. No other buffer of the library holds it.
3. The pages go to their state at rest: no access (the default), or read-only. If the system refuses to take the write
   access away, `Create` fails. On Windows the lock is gone with the access; on macOS that was not measured. On both
   the object gives the lock back before it takes the access away, and it does not report `LockedInMemory` for a
   secret without access at rest.
4. `Create` compares what it got with `ProtectedSecretOptions.Required`. If something is missing it wipes and frees the
   pages and throws.
5. `Expose` opens the pages read-only for the first reader, counts the readers under a lock, and closes the pages when
   the last reader returns. The lock is not held while a reader runs. A refused open leaves the count as it was. A
   refused close leaves the pages readable, and `Protection` then does not report "no access at rest".
6. `Dispose` wipes, unlocks and frees. During a read it only marks the object; the last reader does the rest.
7. An object that is never disposed: the finalizer of the page handle (`SafeHandle`) does step 6.

### Types

One type in one file.

| Type | Visibility | Role |
|---|---|---|
| `ProtectedSecret` | public, sealed, `ISecret` | Owner: `Create` (delegate), `Create` (span), `CreateRandom`, `Expose` (with and without a result), `WriteSecretIntoBuffer`, `Length`, `Protection`, `Dispose`. Holds the reader count and the lock. |
| `SecretProtection` | public flags | What the system gave: `None`, `SystemPages`, `GuardPages`, `NoAccessAtRest`, `LockedInMemory`, `ExcludedFromCoreDump`. |
| `ProtectedSecretOptions` | public | `Required` (flags, default none) and `NoAccessAtRest` (default true). |
| `SecretReader<TState, TResult>` | public delegate | The reader of `Expose` that returns a result. The state argument makes a static lambda possible, so no closure holds the secret. |
| `SecretStore` | internal, abstract | Where the bytes are, and the choice between the two stores. |
| `PageSecretStore` | internal | The store on pages: the state at rest, the flags of `Protection`. |
| `ArraySecretStore` | internal | The store in an array of `SecretBytes`, where the platform has no pages for this class or the system refuses them. |
| `SecretPages` | internal, `SafeHandle` | The mapping, the span over the pages, the wipe before the release. |
| `PageAccess` | internal enum | None, read, read and write. |
| `UnsafeNativeMethods` | internal, partial | Every call of the operating system that the library makes itself. |

There is no pair of a pure .NET and a Bouncy Castle implementation: this is not an algorithm, and the interface that
the rest of the library sees (`ISecret`) exists already.

### Exceptions

| Member | Exception | When |
|---|---|---|
| `Create`, `CreateRandom` | `ArgumentOutOfRangeException` | `length` below 1 |
| `Create` (span) | `ArgumentException` | empty span |
| `Create`, `Expose` | `ArgumentNullException` | no delegate |
| `Create`, `CreateRandom` | `InvalidOperationException` | a protection of `Required` is missing (the message names it), or the system refused to take the write access away |
| `Create`, `CreateRandom` | `OutOfMemoryException` | the process has no memory for the length; the class sets no upper limit |
| `Expose`, `WriteSecretIntoBuffer` | `ObjectDisposedException` | after `Dispose` |
| `Expose`, `WriteSecretIntoBuffer` | `InvalidOperationException` | the system refused to open the pages; the reader count is not changed |
| `WriteSecretIntoBuffer` | `ArgumentException` | the buffer has another length than the secret |
| any | the exception of the caller's delegate | unchanged; after a failed `Create` the pages are wiped and freed |

### Platforms

| Platform | Pages | Lock | No access at rest | Dump |
|---|---|---|---|---|
| Windows x64, Arm64 | `VirtualAlloc` | `VirtualLock`, only for a secret that stays readable at rest, and only within the working set of the process (44 secrets in the measurement) | `VirtualProtect` | measured: not in a full dump at rest |
| Linux, 64-bit | `mmap` | `mlock`, as far as `RLIMIT_MEMLOCK` allows | `mprotect` | measured for `createdump`; `MADV_DONTDUMP` for a core dump of the kernel (not measured) |
| macOS, 64-bit | `mmap` | `mlock`, reported only for a secret that stays readable at rest | `mprotect` | nothing: macOS has no such mark. No probe ran on macOS; the tests of the `mac` job are the only evidence, and they do not ask macOS for the state of a page. |
| All others, every 32-bit process, and every system that refuses the pages | none: an array that never moves | no | no | no |

On the last row `Protection` is `None`, and `Required` is how a caller refuses that.

### Calls of the system, and `unsafe` code

Until 2027-01-01 the library compiled without `AllowUnsafeBlocks`. The owner decided on that day that the calls of the
system follow the form of Microsoft's own code (read on GitHub the same day: `UnsafeNativeMethods` of ASP.NET Core
Data Protection, `Interop` of the .NET runtime): one internal partial class, the library names as constants,
`LibraryImport` declarations, one documentation link per function. The generated code of `LibraryImport` needs
`AllowUnsafeBlocks`, so the project has it now.

`unsafe` code is in two files only: `UnsafeNativeMethods.cs` (the declarations) and `SecretPages.cs` (one property
that makes a span from an address). `Tests/InteropBoundaryTests.cs` reads the sources of the library and fails for a
third file. `SecretPages.cs` carries the argument why its span is correct, and it is the file to read first in a
review.

One difference from the .NET runtime stays: the runtime calls the C library through its own layer of native code,
which hides the differences between systems. This library has no native code, so `UnsafeNativeMethods` carries the
constants of each system (`MAP_ANONYMOUS` is 0x20 on Linux and 0x1000 on macOS), and the pages are used in a 64-bit
process on Linux and macOS only.

## Compared with the owner's note

| Point of the note | In stage 1 | Reason |
|---|---|---|
| Pages of the system with a page without access on each side | Yes | |
| Memory lock, `MADV_DONTDUMP` | Yes, and the result is reported | The note's code locked before it gave access, so the lock always failed |
| No access at rest, opened in a callback, reader count | Yes | The count is raised only after the pages opened; in the note's code a refused open left the count at -1 |
| `SafeHandle` with a critical finalizer, wipe with `CryptographicOperations.ZeroMemory` | Yes | |
| Sealed class, no bytes in `ToString`, state argument for the delegates | Yes | |
| Secret at the right edge of the page (libsodium) | Yes | |
| `LibraryImport` | Yes | Owner's decision of 2027-01-01 |
| The holder replaces `ISecret` | No: it implements `ISecret` | All primitives take it today; `ISecret` does not force an ordinary array, and since 11.2.1 the library fills arrays that never move |
| `requireMemoryLock: true` by default | No: `Required` is empty by default | The usual limits refuse the lock after 13 secrets (Linux container, 64 KB) or 44 (Windows); the result is in `Protection` for the caller to test |
| macOS | Yes (not in the note) | The library runs there |
| Canary before the secret | No | A span checks its bounds; a write before the start needs memory-unsafe code, and the two files that have some do not write there |
| Sealed secrets on the heap under a process key (`Enclave`, `Coffer`), 16 KB pre-key (OpenSSH) | No, stage 3 | A background thread and state that the whole process shares; a decision of its own |
| Compiler rule for the callers of `Expose` | No, stage 4 | |
| `memfd_secret`, `CryptProtectMemory` | No, stage 6 | Each needs its own evidence |

## Formats and compatibility

No wire format and no stored format. New public types only; nothing that exists changes its behaviour. The class is
listed under 11.2.1 in `CHANGELOG.md`, because that is the version in `Main.csproj` on 2027-01-01 and it is not
released. By the version rules a new public type is a minor version; the owner has not changed the number.

## Secrets

The one secret is the content of the pages. It is written once by the caller's delegate, never copied by this class
except into the buffer that `WriteSecretIntoBuffer` gets from its caller (in the library that buffer is from
`SecretBytes` and is wiped after the call), and wiped before the pages go back. On the fallback path the array comes
from `SecretBytes.Allocate`, so `Tests/SecretWipeTests.cs` sees it.

## Tests

`Tests/ProtectedSecretTests.cs`, `Tests/ProtectedSecretDumpTests.cs`, `Tests/InteropBoundaryTests.cs`, rows in
`Tests/SecretWipeTests.cs`. Each "must" of this document with its test:

| Requirement | Test |
|---|---|
| The bytes come back as written, for all three `Create` forms and for lengths around a page | `ASecret_Should_GiveBackItsBytes` |
| The delegate gets zeros and the exact length | `Create_Should_GiveTheInitializerAnEmptySpanOfTheLength` |
| Wrong arguments are refused with the documented types | `Create_Should_RefuseWrongArguments`, `WriteSecretIntoBuffer_Should_RefuseABufferOfAnotherLength` |
| Both forms of `Expose` read and leave | `Expose_Should_AlsoTakeAReaderWithoutAResult` |
| It works as a key of the primitives | `ASecret_Should_BeAKeyForThePrimitives` |
| No use after `Dispose`; a second `Dispose` does nothing | `ASecret_Should_RefuseEveryUse_AfterDispose` |
| The store opens for the first reader and closes after the last, also for a read inside a read and a reader that fails | `TheStore_Should_OpenForTheFirstReader_AndCloseAfterTheLast` (counting store), `ThePages_Should_StayOpen_UntilTheLastReaderReturns` (pages) |
| A refused open leaves the reader count as it was | `ARefusedOpen_Should_LeaveTheReaderCountAsItWas` (counting store) |
| `Dispose` inside a read waits for the reader | `Dispose_InsideARead_Should_ReleaseTheStore_WhenTheReaderReturns` (counting store), `Dispose_InsideARead_Should_LeaveTheBytesUntilTheReaderReturns` (pages and array) |
| `Dispose` during reads on several threads releases once, after the last reader | `Dispose_DuringReads_Should_ReleaseTheStoreOnce_AndAfterTheLastReader` (counting store) |
| Several readers at one time on real pages | `ManyThreads_Should_ReadAtOneTime` |
| The platform gives pages, and `Protection` says what it gave | `Protection_Should_NameWhatThisPlatformGives` |
| A missing required protection refuses the secret, and the secret is wiped | `Required_Should_RefuseWhatTheSystemDidNotGive`, rows in `SecretWipeTests` |
| The pages are wiped before they go back: `Dispose`, a failed `Create`, the finalizer | `ThePages_Should_HoldZeros_BeforeTheyGoBack` |
| The array of the fallback is wiped: `Dispose`, a failed `Create`, the finalizer | rows in `SecretWipeTests`, `TheArray_Should_BeWiped_WhenNobodyDisposedTheSecret` |
| No access at rest, read-only during a read, never writable after `Create`; pages without access on both sides; the secret ends at the end of its pages (Windows, Linux) | `ThePages_Should_HaveNoAccess_BetweenTwoReads`, `ThePages_Should_LieBetweenTwoPagesWithoutAccess` |
| The lock and the dump mark are what `Protection` says (Windows: `QueryWorkingSetEx`; Linux: `smaps`) | `TheSystem_Should_AgreeWithProtection` |
| A full dump of the process, written by another process, does not hold a secret at rest, and holds the control (Windows, Linux) | `AFullDump_Should_NotHoldASecretAtRest` |
| `unsafe` code and calls of the system are in two files only | `OnlyTwoFilesOfTheLibrary_Should_WorkWithAddresses_OrCallTheSystem` (source text), `EveryCallOfTheSystem_Should_BeDeclaredInOneClass` (the built library) |
| Linux: a secret at rest keeps its lock and reports it | `OnLinux_ASecretAtRest_Should_KeepItsLock` (skipped with a reason where the system gives no lock) |

The tests of the reader count use `Tests/CountingSecretStore.cs`. With real pages a defect of the count is a read of
closed or freed memory, which stops the test process; with the counting store it is a failed assertion.

macOS has no test that asks the system for the state of a page: the functional tests and `Protection` are all that
runs there. The dump test and the page-state tests are skipped on macOS with a reason, not passed. Manual run
53210606333 of `build.yml` on commit `05d9712` (macOS runner of GitHub, both frameworks): the tests of behaviour, of the
threads and of the wipe passed with pages from `mmap`, and `Protection` was `SystemPages`, `GuardPages` and
`NoAccessAtRest` for a secret at rest; six tests were skipped (page state, lock and dump mark, dump, the Linux lock).

Not tested, because the tests cannot make the system refuse: a refused change of protection (`Seal`, `Open` and
`Close` of `PageSecretStore`), a mapping that fails half-way (`SecretPages.Map`), and a secret without a lock on
Windows. On Linux a secret without a lock is tested only in a container that is started with a lock limit.

`Tests/ProcessDump.cs` does what a tool that steals credentials also does: on Windows a PowerShell child process calls
`MiniDumpWriteDump` on the test process, and on Linux the test process lets other processes of the same user trace it
for the time of the dump. A security product can refuse that or report it; the test then fails and does not pass. The
dump is a file in a directory of its own under the temporary directory, and the test deletes it.

## Gates

- `dotnet build Security.sln` with 0 warnings; `dotnet test Tests/Tests.csproj` passes on both frameworks on Windows,
  and on `net11.0` in the Linux containers.
- Each test of the table fails when its check or its protection is taken out (the `mutate` skill).
- An independent read-only review of the diff, with `SecretPages.cs` first.
- A manual run of the `mac` job, because no other machine runs that code.
- `CHANGELOG.md`, `AGENTS.md` and the package notes in the same commit.

## Stages

1. **Holder on pages of the system** (this document; in work). Ends with the gates above.
2. **Several secrets in one locked page.** One page per secret spends the usual lock limits after 13 to 44 secrets.
   Not started.
3. **Sealed secrets.** Secrets encrypted on the heap under one process key that lives in a `ProtectedSecret`
   (memguard's `Enclave` and `Coffer`, the pre-key of OpenSSH). Not started; it adds a background thread and state
   that the whole process shares.
4. **Compiler rule for `Expose`.** Report a reader that copies the span to the heap or gives the secret to a logger.
   Not started.
5. **Primitives read the pages directly.** Today a primitive copies the key into a wiped buffer of `SecretBytes`
   first. An internal path from `ProtectedSecret` to the primitive can remove that copy. Not started.
6. **Further marks of the system**, each with a measurement first: `memfd_secret` (Linux 5.14), `MADV_WIPEONFORK`,
   `CryptProtectMemory`, `WerRegisterExcludedMemoryBlock`. Not started.

## Choices of stage 1 that a later stage can change

- A refused lock does not refuse the secret: the secret is made and `Protection` reports the missing lock. A caller
  that needs the lock sets `Required`.
- One default for all platforms: no access at rest. On Windows and macOS that default means no lock.
- One exception type, `InvalidOperationException`, for a missing required protection and for a system that refuses a
  change of protection.
- No upper limit on the length.
