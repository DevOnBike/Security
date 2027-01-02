# Protected secret: architecture and plan

Status on 2027-01-01: stage 1 is on branch `cra-file` (commit `05d9712` and the corrections after it); it is not merged
and not released. Status on 2027-01-02: stage 3 (`SecretVault`) is done on the same branch; stages 2, 5
and 6 are not started, and stage 4 is done for copies. Later that day the owner made the public part smaller: see
"What a user sees". Where a section above it says that `ProtectedSecret` or `Expose` is for a caller, that caller is now the library. The origin is the owner's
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
are approximate. macOS was not measured. A second set of probes ran on 2027-01-02 (.NET 11.0.1, the same Windows and
the Alpine container); its rows carry that date.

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
| Secrets that got a lock, readable at rest | 44 of 20 000. The default working set has a minimum of 200 KB (50 pages); the next `VirtualLock` failed with error 1453, `ERROR_WORKING_SET_QUOTA` (2027-01-02) | 30 000 of 30 000 without a limit. With a limit the count is the limit divided by the page size: 0 with 0, 16 with 64 KB, 64 with 256 KB, 256 with 1 MB (2027-01-02; the probe of 2027-01-01 counted 13 with 64 KB because it held other secrets first) |
| A larger limit (2027-01-02) | `SetProcessWorkingSetSize` with a minimum of 16 MB: 4 090 of 6 000. With a minimum of 100 MB: 20 000 of 20 000 | `CAP_IPC_LOCK` in the effective set of the process removes the limit: 30 000 as root with a limit of 64 KB. For a user that is not root `--cap-add IPC_LOCK` changed nothing (16): the effective set of that process is empty. A user that is not root and has no limit: 30 000 |
| 2 000 secrets without a lock, then memory pressure (300 MB of memory, 700 MB of other data; 2027-01-02) | Not measured | All 2 000 pages in the swap space (`Swap:` in `smaps`), with no access at rest; all read back right after it. With a lock: 0 pages in the swap space, while the process had 448 768 kB there. Without swap space the kernel stopped the process (exit 137) |
| Core dump that the kernel writes (`core_pattern` names a file, `coredump_filter` 0x33; 2027-01-02) | Not applicable | Not in the file: a secret of the library, readable at rest and without access (both have the mark `MADV_DONTDUMP`). In the file: a page without access that has no mark, a readable page without the mark, and the control in a pinned array |
| Code touches a page that it may not touch: a read at rest, a read of the first byte after the secret, a write inside `Expose` (2027-01-02) | `AccessViolationException`, "Fatal error", and the process stops; no `catch` sees it | The same, then `Aborted` |
| A program compiled ahead of time (`PublishAot`, `linux-musl-x64`; 2027-01-02) | Not measured | No trim or AOT warning from the class; pages, lock and no access as in the normal program; 3 000 secrets with a lock |
| Arm64 (2027-01-02) | Not measured | Only under the emulation of Docker Desktop (QEMU, page of 4 KB): the class worked, and a read at rest stopped the process. Under the emulator `smaps` showed no lock and no dump mark while `Protection` reported both, so that run is no evidence for the two. No Arm64 machine ran the code |
| One `Expose` with an empty reader, no access at rest | about 1500 ns | about 700 ns |
| The same, readable at rest | about 25 ns | about 40 ns |
| The library name `libc` | Not applicable | Resolves with musl and with the GNU C library |

Two results of 2027-01-02 that the design depends on. First, the two writers of a dump on Linux do opposite things:
`createdump` leaves out a page without access and does not obey the mark, and the kernel obeys the mark and writes a
page without access. A secret is out of both only with no access at rest and with the mark, which is the default.
Second, no access does not keep a page out of the swap space. Only the lock does.

Not measured: a dump of Windows Error Reporting; the page file of Windows under memory pressure; whether macOS keeps
the lock of a page without access, and everything else on macOS; a hibernation file; a page size other than 4 KB; a
real Arm64 machine; a program compiled ahead of time on Windows, and the rest of the library in such a program;
systemd and Kubernetes (they set the same limit and the same capability that the container runs set by hand). The
automatic tests ask the system for the state of the pages and do not cause the fault; the fault was caused by the
probe only.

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
| `ProtectedSecret` | internal since 2027-01-02, sealed, `ISecret` | Owner: `Create` (delegate), `Create` (span), `CreateRandom`, `Expose`, `WriteSecretIntoBuffer`, `Length`, `Protection`, `Dispose`. Holds the reader count and the lock. |
| `SecretProtection` | public flags | What the system gave: `None`, `SystemPages`, `GuardPages`, `NoAccessAtRest`, `LockedInMemory`, `ExcludedFromCoreDump`. |
| `ProtectedSecretOptions` | internal since 2027-01-02 | `Required` (flags, default none) and `NoAccessAtRest` (default true). |
| `SecretReader<TState, TResult>` | internal delegate since 2027-01-02 | The reader of `Expose`. The state argument makes a static lambda possible, so no closure holds the secret. |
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
| `Create`, `CreateRandom` | `SecretProtectionException` | a protection of `Required` is missing (the message names it), or the system refused to take the write access away |
| `Create`, `CreateRandom` | `OutOfMemoryException` | the process has no memory for the length; the class sets no upper limit |
| `Expose`, `WriteSecretIntoBuffer` | `ObjectDisposedException` | after `Dispose` |
| `Expose`, `WriteSecretIntoBuffer` | `SecretProtectionException` | the system refused to open the pages; the reader count is not changed |
| `WriteSecretIntoBuffer` | `ArgumentException` | the buffer has another length than the secret |
| any | the exception of the caller's delegate | unchanged; after a failed `Create` the pages are wiped and freed |

### Platforms

| Platform | Pages | Lock | No access at rest | Dump |
|---|---|---|---|---|
| Windows x64, Arm64 | `VirtualAlloc` | `VirtualLock`, only for a secret that stays readable at rest, and only within the minimum working set of the process (44 secrets with the default; `SetProcessWorkingSetSize` raises it) | `VirtualProtect` | measured: not in a full dump at rest |
| Linux, 64-bit | `mmap` | `mlock`, one page per `RLIMIT_MEMLOCK` / 4 KB, or without a limit with `CAP_IPC_LOCK` | `mprotect` | measured: not in a dump of `createdump` (no access at rest) and not in a core dump of the kernel (`MADV_DONTDUMP`) |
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
| The holder replaces `ISecret` | No: it implements `ISecret` | All primitives take it today; `ISecret` does not force an ordinary array, and since 11.3.0 the library fills arrays that never move |
| `requireMemoryLock: true` by default | No: `Required` is empty by default | The usual limits refuse the lock after 13 secrets (Linux container, 64 KB) or 44 (Windows); the result is in `Protection` for the caller to test |
| macOS | Yes (not in the note) | The library runs there |
| Canary before the secret | No | A span checks its bounds; a write before the start needs memory-unsafe code, and the two files that have some do not write there |
| Sealed secrets on the heap under a process key (`Enclave`, `Coffer`), 16 KB pre-key (OpenSSH) | Not in stage 1. Stage 3 has it since 2027-01-02 (`SecretVault`), without a background thread and without state that the whole process shares | Owner's decision of 2027-01-02 |
| Compiler rule for the callers of `Expose` | Not in stage 1. `HMD011` since 2027-01-02, for copies | |
| `memfd_secret`, `CryptProtectMemory` | No, stage 6 | Each needs its own evidence |

## Formats and compatibility

No wire format and no stored format. Stage 1 adds public types only, and nothing that exists changes its behaviour.
(After stage 1, on 2027-01-02, the owner moved the types of `Sources/Main/Primitives` to the namespace
`DevOnBike.Heimdall.Primitives`; for `SafeByteArray` and `SafeByteSpan`, which 11.2.0 has, that is a change that a
caller sees, and `CHANGELOG.md` states it.) A new public type is a minor version: on 2027-01-02 the owner changed the version of the branch from 11.2.1 to 11.3.0 for
this class. It is not released.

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
| It works as a key of the primitives | `ASecret_Should_BeAKeyForThePrimitives` |
| No use after `Dispose`; a second `Dispose` does nothing | `ASecret_Should_RefuseEveryUse_AfterDispose` |
| The store opens for the first reader and closes after the last, also for a read inside a read and a reader that fails | `TheStore_Should_OpenForTheFirstReader_AndCloseAfterTheLast` (counting store), `ThePages_Should_StayOpen_UntilTheLastReaderReturns` (pages) |
| A refused open leaves the reader count as it was | `ARefusedOpen_Should_LeaveTheReaderCountAsItWas` (counting store) |
| `Dispose` inside a read does not block, and the release comes when the reader returns | `Dispose_InsideARead_Should_ReleaseTheStore_WhenTheReaderReturns` (counting store), `Dispose_InsideARead_Should_LeaveTheBytesUntilTheReaderReturns` (pages and array) |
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

Checked by hand on 2027-01-02, and no test of the suite: the finalizer does not release a secret under a reader of
`Expose`, also when nobody else holds the secret. A reader forced three collections and then read the right bytes, from
pages and from the array (Windows, `net11.0`, Release build). With the code after the reader taken out of `Expose` the
same check failed. It can fail only when the runtime compiles with full optimization from the first call
(`DOTNET_TieredCompilation=0`), which no CI job does. Repeat it when `Expose` or `Leave` changes.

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
2. **Several secrets in one locked page.** One page per secret spends the usual lock limits after 16 to 44 secrets.
   Not started.
3. **Sealed secrets.** Secrets encrypted on the heap under one pre-key that lives in a `ProtectedSecret`
   (`SecretVault`, `SealedSecret`). Done on 2027-01-02; see "Stage 3" below. It is also the answer to the lock
   limit for an application with many keys, so stage 2 is not necessary for that.
4. **Compiler rule for `Expose`.** Report a reader that copies the span to the heap: done on 2027-01-02 as `HMD011`.
   Report a reader that gives the secret to a logger: not started.
5. **Primitives read the pages directly.** Today a primitive copies the key into a wiped buffer of `SecretBytes`
   first. An internal path from `ProtectedSecret` to the primitive can remove that copy. Not started.
6. **Further marks of the system**, each with a measurement first: `memfd_secret` (Linux 5.14), `MADV_WIPEONFORK`,
   `CryptProtectMemory`, `WerRegisterExcludedMemoryBlock`. Not started.

## What a user sees

Owner's order of 2027-01-02: the API for a user who starts with the package is simple, and what a user does not need is
internal. None of these types was in a release before that day, so nobody has to change code for it.

| Point | Decision | Why |
|---|---|---|
| The way in | `SecretVault` only. `ProtectedSecret` is internal | The vault gives the same protection for any number of secrets. What a user loses: a use of 0.7 to 1.5 microseconds instead of 17 to 29. A public `ProtectedSecret` can come back later without a break; to take it away after a release would be one |
| The read | `SealedSecret.Open()` in a `using`. `SealedSecret` has no `Expose`. What `ISecret` gives (`WriteSecretIntoBuffer`, and the extensions `Fill` and `GetBytes`) stays: the ciphers read their keys with it | Two forms of one read are a choice that a user must understand first. With a sealed secret the mistakes that `Open()` allows are mild: a forgotten `using` leaves one copy that is not wiped, and a span that is read too late holds zeros. Over pages (`ProtectedSecret`) the same mistakes leave the pages open or stop the process, so that class has `Expose` and no `Open()` |
| Members that only the tests called | Deleted on 2027-01-02: `SealedSecret.Expose` (both forms), `ProtectedSecret.Expose` without a result, and `ProtectedSecret.Open()` with its tickets and its static set of secrets with an open read | Code without a caller in the class that holds the master key must still be correct and reviewed. The tickets and the set existed for that one member |
| The delegate form of `Seal` | Deleted on 2027-01-02 (owner's order); it was internal before, and `SealRandom` was its one caller | `SafeByteArray.Create`, a read into its span and `Seal(buffer)` do the same with types that a user knows |
| Weak protection | `Create()` throws when the system does not give `SystemPages` and `NoAccessAtRest`. Before, it made the vault and only `Protection` showed it | A user of the simple form does not read `Protection`, and the promise is "not in a dump" |
| Options | One property, `SecretVaultOptions.Required`. The form of the pages follows from it | With `NoAccessAtRest` as a second option a caller could require a protection and turn it off |
| The name | "Master key" in the code and in the guide; "pre-key" is the word of OpenSSH and stays where this file speaks about it | A user knows the first word |

For the deletion, 13 defects were tried on 2027-01-02 in `ProtectedSecret`, `SealedSecret`, `SecretAccess` and the rule
`HMD011` (a lock taken out of each of three methods, a wrong reader count, a read that wipes nothing, two reads with one
buffer, a rule that does not look), and each made a test fail.

`Tests/PrimitivesPublicApiTests.cs` lists every public member, and `Tests/SecretVaultOptionsTests.cs` pins the default
and what each value of `Required` makes of the pages. 15 defects were tried on 2027-01-02 (a weaker default, options
that are ignored, each member public again, a setter in place of `init`, a public event, a refused vault that does not wipe its master
key, a lock that the vault never asks for), and each made a test fail. The setter, the
event and the lock passed the first form of the tests; an independent review found them.

## Stage 3: `SecretVault` and `SealedSecret`

Owner's decision of 2027-01-02: any number of secrets, encrypted in memory under one master key in a protected page,
after the model of OpenSSH.

### Goal

An application holds thousands of keys (one per tenant, per user, per session). With one `ProtectedSecret` per key
the lock limit of the system ends after 16 to 44 keys, and each key maps three pages. With a vault the application
has one protected region, and each key is an encrypted record on the ordinary heap. A dump of the process and the
swap space then hold ciphertext.

### The model, and what differs

Read on 2027-01-02 in `sshkey.c` of openssh-portable (branch `master`): `SSHKEY_SHIELD_PREKEY_LEN` is `16 * 1024`,
`SSHKEY_SHIELD_CIPHER` is `"aes256-ctr"`, `SSHKEY_SHIELD_PREKEY_HASH` is SHA-512; the pre-key is a field of each key
(`k->shield_prekey`); `sshkey_prekey_alloc` maps it with `MAP_CONCEAL` or `MAP_NOCORE` where they exist, or marks it
with `MADV_DONTDUMP`. From the main session's knowledge of that file, not read on that day: the cipher key and the IV
are the SHA-512 hash of the pre-key, the only check after the decryption is a padding check, and a key is shielded
again with a new pre-key after each use. The secure heap of OpenSSL (`CRYPTO_secure_malloc`) is another design: one
locked region that holds many keys without encryption, which is stage 2 of this plan. Its documentation page did not
load in full on 2027-01-02, so that sentence is also from knowledge.

| Point | OpenSSH | `SecretVault` |
|---|---|---|
| Pre-key | 16 KB, one per key | 16 KB (`SecretVault.MasterKeySizeInBytes`, a constant), one per vault |
| Where the pre-key is | Memory that is left out of core dumps | One `ProtectedSecret`: no access between two uses, lock and dump mark as the system gives them |
| Key of the cipher | Hash of the pre-key | HKDF-SHA-512: extract over the whole pre-key with the salt of the record (32 random bytes), expand to 44 bytes with the label `DevOnBike.Heimdall.SecretVault.v1`; 32 bytes are the key, 12 the nonce |
| Cipher | AES-256-CTR, no authentication | AES-256-GCM, tag of 16 bytes |
| A damaged record | A padding check | `DamagedSecretException`; the destination holds zeros |
| After a use | A new pre-key and a new encryption | The record stays as it is; the buffers of the use are wiped |

Why authenticated: a changed bit in a record (a memory error, Rowhammer) must not give a key that differs in one
bit and is then used, because a signature or a decryption with such a key can leak the right one.

Why one key per record: the salt is random and 256 bits long, so the derived key and nonce encrypt one message. No
counter and no nonce limit exist.

### Types

| Type | Kind | Task |
|---|---|---|
| `SecretVault` | public, sealed, `IDisposable` | `Create(SecretVaultOptions)`, `Seal(ReadOnlySpan<byte>)`, `SealRandom(length)`, `Protection` (of the master key), `Dispose`; internal: `MasterKeySizeInBytes`, `MaxSecretLength` |
| `SealedSecret` | public, sealed, `ISecret` | `Length`, `Open`, `WriteSecretIntoBuffer`, `Dispose` |

Both are in `Sources/Main/Primitives` and in the namespace `DevOnBike.Heimdall.Primitives`. A record is
`salt (32) || tag (16) || ciphertext`, in an ordinary array: it holds no readable secret. The derived bytes and the
secret of one use are in buffers of `SecretBytes`, so `Tests/SecretWipeTests.cs` reads them.

The lengths. The pre-key is not an input: its length is a constant, and a `ProtectedSecret` has no limit of one page
(16 384 bytes are four data pages; 40 000 bytes were measured too). So the pre-key needs no validation of its
length. It takes four pages of the lock limit, once. The secret of the caller is validated: at least 1 byte, at most
`SecretVault.MaxSecretLength` (the longest array of the runtime less the 48 bytes that a record adds).

Exceptions: `ArgumentException` (an empty span, a span that is too long, a buffer of another length),
`ArgumentOutOfRangeException` (a length below 1 or above the maximum),
`ObjectDisposedException` (the secret or the vault), `DamagedSecretException` (a damaged record or pre-key),
`SecretProtectionException` (`Create`: a required protection is missing), `UnsupportedPlatformException` (`Create`:
no AES-GCM).

No pair of implementations: the class is a holder and not a primitive, and a record never leaves the process, so
there is no format that two stacks must agree on. It uses AES-GCM and HKDF of the platform with spans. `IAesGcm` returns the plaintext in an ordinary array, which
would be one more copy of the secret in memory that moves. `IKeyDerivationFunction` has a span overload, but its
platform class calls `HKDF.DeriveKey`, which refuses 16 KB on Windows with .NET 11 (see the measurements), and the
extract step must be the only code that runs while the pages of the pre-key are open.

### Threat model

| A copy of the memory at this moment | Holds |
|---|---|
| Between two uses, pre-key with `NoAccessAtRest` | The records. Not a secret and not the pre-key (measured with a full dump on Windows and Linux, `SecretVaultDumpTests`) |
| Between two uses, `Protection` is `None` (no pages on this platform, or the system refused them) | The records and the pre-key: every secret. `Required` refuses such a vault |
| During a use (about 20 microseconds) | The pre-key in readable pages during one SHA-512 pass; after it the derived key and the secret of this use in buffers that never move. A dump that holds the pre-key opens every secret of the vault. The pages are open while a reader of any secret derives its key, so at 10 000 uses per second the vault is in this state about a sixth of the time |
| The swap space or the page file | The records. The pre-key where it has no lock (no access does not keep a page out of the swap space): that is the default on Windows and macOS, where a secret has no access at rest or the lock and not both |
| After `SealedSecret.Dispose` | The record, until the memory is used again: it is not wiped, and the pre-key still opens it while the vault lives |

Not stopped, as for `ProtectedSecret`: code in the process, a debugger, a process that may trace this one.

The caller gives the length and the bytes, and a record never comes from outside the process. So there is no parser
of outside data here. A damaged record is tested all the same, bit by bit.

### Measurements of 2027-01-02

The rows with `Expose` are of `SealedSecret.Expose`, which was deleted later that day. The rows with `Open()` are the
medians of seven rounds of 20 000 reads in a Release build, one thread, .NET 11.

| Question | Windows | Linux (Alpine container) |
|---|---|---|
| One `Expose` of a secret of 32 bytes | about 24 microseconds | about 17 microseconds |
| One `Expose` of a secret of 4 096 bytes | about 26 microseconds | about 20 microseconds |
| One `Open()` of a secret of 32 bytes | 28.9 microseconds (26.4 to 32.3) | 17.4 microseconds (17.1 to 19.6) |
| One `Open()` of a secret of 4 096 bytes | 30.1 microseconds (29.5 to 35.1) | 18.2 microseconds (18.1 to 18.6) |
| One `SealRandom(32)` | about 24 microseconds | about 18 microseconds |
| 200 000 secrets of 32 bytes in one vault | 4.9 s; 144 bytes of heap each | 3.7 s; 144 bytes of heap each |
| `Protection` of the vault after them | unchanged | unchanged, with the lock |
| `HKDF.DeriveKey` of the platform with an input of 16 KB | .NET 11.0.1: `CryptographicException`, error 0xC100000D (the call gives the input to the system as one key). .NET 10.0.16: works | not tried |

So the class calls `HKDF.Extract` and then `HKDF.Expand`, which take 16 KB on both frameworks and both systems. The
times are from a loop of 20 000 uses on one thread of a machine that did other work.

### Tests

| Requirement | Test |
|---|---|
| The bytes come back, for both `Seal` forms, `Open` and `WriteSecretIntoBuffer`, lengths 1 to 70 000 | `ASealedSecret_Should_GiveBackTheBytesThatWereSealed`, `WriteSecretIntoBuffer_Should_WriteIntoTheSegment_AndNotBesideIt` |
| The record does not hold the secret; two seals of one secret differ | `TheRecord_Should_NotHoldTheSecret_AndDifferForEachSeal` |
| The record is HKDF-SHA-512 over the pre-key, then AES-256-GCM (label, layout, split of the derived bytes, pre-key of 16 384 bytes) | `TheRecord_Should_BeHkdfSha512OverTheMasterKey_ThenAes256Gcm`: HKDF from its definition with HMAC |
| Every damaged bit of a record is an error, and the buffer of the caller holds zeros | `EveryDamagedBitOfARecord_Should_BeAnError_AndNeverAnotherSecret` |
| Another pre-key does not open a record; two vaults have different pre-keys | `ARecord_Should_NotOpenWithTheMasterKeyOfAnotherVault` |
| It is a key for a primitive | `ASealedSecret_Should_BeAKeyForAPrimitive` |
| It is the private key of a signer (`ISigner.CreateSignature(data, ISecret)`, added on 2027-01-02) | `SigningWithSecretTests`, and the rows of `SecretWipeTests` whose name starts with `signer` |
| It is the private key of a KEM and of the hybrid scheme (`IKeyDecapsulator.Decapsulate(ISecret, …)`, `IHybridDecryptor.Decrypt(…, ISecret, ISecret)`, added on 2027-01-02) | `DecapsulationWithSecretTests`, `HybridDecryptionWithSecretsTests`, and the rows `… with a secret` and `… with two secrets` of `SecretWipeTests` |
| 20 000 secrets, one protected region, no pages per secret | `AVault_Should_HoldManySecrets_WithOneProtectedRegion` |
| Several threads; `Dispose` of the secret or of the vault during reads gives the secret or `ObjectDisposedException` | `ManyThreads_Should_ReadTheirOwnSecrets`, `Dispose_DuringReads_Should_GiveTheSecretOrObjectDisposed` |
| No use after `Dispose`; the error names the vault; `SealRandom` makes no secret for a disposed vault | `ADisposedSecretOrVault_Should_RefuseEveryUse` |
| Wrong arguments | `TheVault_Should_RefuseWrongArguments` |
| The pre-key is one `ProtectedSecret` of 16 384 bytes with the options of the caller, and goes back with zeros | `TheMasterKey_Should_BeOneProtectedSecret_WithTheOptionsOfTheCaller` |
| The derived key and the secret of each use are wiped, also after a failure | the rows of `SecretWipeTests` whose name starts with `vault` |
| A full dump holds a record, and neither a sealed secret nor the pre-key | `SecretVaultDumpTests.AFullDump_Should_HoldTheRecords_AndNeitherASealedSecretNorTheMasterKey` |

Mutations on Windows, `net11.0`: 32 were tried, each one change of `SecretVault.cs` or `SealedSecret.cs`. 30 made a
test fail. Two did not, and cannot: without the explicit clear of the destination after a failed decryption the
buffer still holds zeros, because the platform clears it too; and a span longer than `MaxSecretLength` needs 2 GB,
which no test allocates. Outside what these tests can see, so not in the 32: the check for a platform without
AES-GCM, the release of the two `AesGcm` objects, and the quality of the random bytes of a salt or of `SealRandom`
(a test sees that two values differ, not that they are unpredictable). Full suite after the stage: Windows `net11.0` and `net10.0`, and `net11.0` in the Alpine container (1524
passed, none skipped).

Not tested: a platform without AES-GCM; macOS (no run of the `mac` job after this stage); the dump on macOS.

### Not in this stage

- A change of the pre-key while the vault lives (memguard does it with a background thread). It needs a list of all
  records and a second encryption of each.
- One vault that the whole process shares by default. The application makes its vault and gives it to its parts.
- A new encryption after each use, as OpenSSH does. The record does not change, so it is safe for readers on several
  threads without a lock.
- A record as a format. The label has a version, but nothing reads a record of another process.

## Choices of stage 1 that a later stage can change

- A refused lock does not refuse the secret: the secret is made and `Protection` reports the missing lock. A caller
  that needs the lock sets `Required`.
- One default for all platforms: no access at rest. On Windows and macOS that default means no lock.
- One exception type, `SecretProtectionException` (an `InvalidOperationException`), for a missing required protection and for a system that refuses a
  change of protection.
- No upper limit on the length.
