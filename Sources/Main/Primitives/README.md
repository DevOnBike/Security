# Primitives: key material in memory

The types in this directory hold key material in the memory of the process: for one method call, between two calls,
or for the whole life of the application. They are in the namespace `DevOnBike.Heimdall.Primitives`.
"Primitives" is here the .NET word for basic types. It does not mean a cryptographic primitive: the
ciphers, signatures and key derivation functions are in the other directories, and each of them uses these types.

Read the section "What none of these types do" before you rely on one of them.

## Contents

- [The problem](#the-problem)
- [Which type for which case](#which-type-for-which-case)
- [`SafeByteSpan`](#safebytespan): a secret on the stack, for one method
- [`SafeByteArray`](#safebytearray): a secret in an array that never moves, for one method
- [`SafeByteSpan` or `SafeByteArray`](#safebytespan-or-safebytearray): the differences, side by side
- [`SecretBytes`](#secretbytes-internal) (internal): the one place that allocates such arrays
- [`ProtectedSecret`](#protectedsecret): a key in pages of the operating system, between two uses
- [`SecretVault` and `SealedSecret`](#secretvault-and-sealedsecret): any number of keys under one protected pre-key
- [A read in a `using`: `SecretAccess`](#a-read-in-a-using-secretaccess)
- [Use from several threads](#use-from-several-threads)
- [The internal parts](#the-internal-parts)
- [What none of these types do](#what-none-of-these-types-do)
- [Tests and measurements](#tests-and-measurements)
- [Compiler rules](#compiler-rules)

## The problem

A key in an ordinary `byte[]` has four defects that the owner of the key does not see:

1. **The garbage collector moves arrays.** A move leaves the old bytes behind. `Array.Clear` then wipes the new
   place only, and the old copy stays until the memory is used again.
2. **Nobody wipes the array.** A key that is not wiped stays in memory long after its last use.
3. **The memory is readable for everything.** A full dump of the process (a crash dump, a support dump, a tool that
   steals credentials) holds every key that is in ordinary memory at that moment.
4. **The system writes memory to disk.** A page that the process does not use goes to the swap space or the page
   file, and the key is then in a file.

The types answer these defects in steps. Each step costs more and protects more:

| Defect | `SafeByteSpan` | `SafeByteArray` | `ProtectedSecret` | `SealedSecret` in a `SecretVault` |
|---|---|---|---|---|
| A move leaves a copy | no move (stack) | no move (Pinned Object Heap) | no move (pages of the system) | no move (as `SafeByteArray`, during a use only) |
| No wipe | wiped by `Dispose` | wiped by `Dispose` | wiped by `Dispose` and by the finalizer | the buffers of each use are wiped; the pre-key as `ProtectedSecret` |
| A dump holds the key | yes, while it is in use | yes, while it is in use | not at rest (measured on Windows and Linux) | not at rest where the pre-key has no access at rest: the dump holds the encrypted record |
| Swap holds the key | possible | possible | not with a memory lock (see the limits) | the swap holds the encrypted record, and the pre-key unless it has a memory lock (see the limits) |
| Cost of one use | none | one small allocation | 0.7 to 1.5 microseconds | 17 to 26 microseconds (one SHA-512 pass over 16 KB and one decryption) |
| How many | any | any | a lock for some tens; pages for tens of thousands | any |

## Which type for which case

| The case | Use |
|---|---|
| Key bytes that live inside one method, with a small fixed size | `SafeByteSpan` over `stackalloc` |
| Key bytes that live inside one method, with a size that is known at run time, or that an API wants as `byte[]` | `SafeByteArray.Create(length)` |
| One key, or some keys, that the application holds between two uses: a master key, a signing key, a key-encryption key | `ProtectedSecret` |
| Many keys that the application holds between two uses: a key per tenant, per user, per session | one `SecretVault`, and a `SealedSecret` per key |
| A key that is read many thousand times per second | `ProtectedSecret` with `NoAccessAtRest = false`, and read "What you lose" there |
| A key that must be safe from an administrator, from code in the process, or from a copy of the machine | none of these: a hardware module, a key service or a key store of the operating system |

`ProtectedSecret` and `SealedSecret` are `ISecret` (ASP.NET Core Data Protection), so every cipher, key wrapper and
key derivation function of this library takes them as a key.

## `SafeByteSpan`

**The problem it solves.** A method derives or copies a key for its own use, and the key must not stay in memory
after the method returns.

**Architecture.** A `ref struct` over a `Span<byte>`, normally over `stackalloc`. Stack memory does not move, so
`Dispose` wipes the only copy (`CryptographicOperations.ZeroMemory`, which the compiler does not remove). The type
cannot leave the stack: it cannot be a field of a class, and it cannot cross an `await`.

**When.** A small buffer of a fixed size (a key, a nonce, a sub-key), in a method that is not `async`. Keep
`stackalloc` small, some hundred bytes at most.

```csharp
using var subKey = new SafeByteSpan(stackalloc byte[32]);

keyDerivationFunction.DeriveKey(inputKey, subKey, label, context); // IKeyDerivationFunction, the Span overload

using var aes = new AesGcm(subKey.ReadOnlySpan, 16);
// ... use aes; subKey is wiped at the end of the method
```

**Limits.** The tests of the library cannot see a buffer on the stack, so no automatic test proves this wipe
(`Tests/SecretWipeTests.cs` says so). The buffer is ordinary memory while the method runs.

## `SafeByteArray`

**The problem it solves.** The same as `SafeByteSpan`, for a buffer that must be an array: the size is known only
at run time, an API takes `byte[]` or `ArraySegment<byte>`, or the method is `async`.

**Architecture.** A `readonly struct` over a `byte[]`. `SafeByteArray.Create(length)` allocates the array on the
Pinned Object Heap, where the garbage collector never moves it, so `Dispose` wipes the only copy and no `fixed`
statement is necessary. It converts to `byte[]`, `Span<byte>` and `ReadOnlySpan<byte>`.

**When.** Inside one method, with `using`. This is the buffer that every primitive of the library fills from the
`ISecret` of the caller.

```csharp
using var key = SafeByteArray.Create(secret.Length);

secret.Fill(key); // ISecret -> the buffer (extension method of SecretExtensions)

using var aes = new AesGcm(key.ReadOnlySpan, 16);
// ... use aes; key is wiped at the end of the method
```

**Limits.**

- It is a struct. A copy of it does not know that another copy was disposed, and a key that is read after `Dispose`
  is a key of zeros. Do not put it into a field that lives with an object, and do not put it into a public
  signature. For a key that lives longer than one method use `ProtectedSecret`.
- A struct has no finalizer: a forgotten `Dispose` leaves the secret in memory.
- `new SafeByteArray(array)` wraps an array of the caller. The wipe is then reliable only if that array cannot move.
- The buffer is ordinary process memory: a dump that is made during the use holds it, and it can go to the swap space.

## `SafeByteSpan` or `SafeByteArray`

Both are a buffer for a key inside one method, and both wipe it in `Dispose`. They differ in where the bytes are,
and the rest follows from that.

| | `SafeByteSpan` | `SafeByteArray` |
|---|---|---|
| Kind of type | `readonly ref struct` over a `Span<byte>` | `readonly struct` over a `byte[]` |
| Where the bytes are | where the span points, normally the stack of the method (`stackalloc`) | an array on the Pinned Object Heap (`SafeByteArray.Create`) |
| Why the wipe clears the only copy | stack memory does not move | the garbage collector never moves an array of that heap |
| Allocation | none | one array for each `Create` (its time was not measured) |
| Size | a constant, some hundred bytes at most. The stack is small, and an overflow stops the process; no `catch` sees it | any array size, known at run time |
| A size from input | never | after the check of that input, not before |
| An `async` method | cannot live across an `await` (compiler error CS4007) | can |
| A field of a class | the compiler refuses it (CS8345) | the compiler accepts it, and it is wrong: see the limits of `SafeByteArray` |
| What an API gets | `Span<byte>` or `ReadOnlySpan<byte>` | the same, and `byte[]` (so also `ArraySegment<byte>`) |
| The key of an `ISecret` | no: an `ISecret` writes into an array | yes: `secret.Fill(key)` |
| Members | `Buffer`, `ReadOnlySpan`, `Length` | `Span`, `ReadOnlySpan`, `Length`, `Create(length)` |
| A copy of the value | the same memory; the value cannot leave the stack | the same array; the value can go into a field or a task, and after `Dispose` it reads zeros |
| A forgotten `Dispose` | the bytes stay in the stack until a later call writes over them | the bytes stay in the array until the collector frees it and the memory is used again |
| The wipe in the tests of the library | not observed: a test cannot see a buffer on the stack | observed: `Tests/SecretWipeTests.cs` reads each buffer after its operation |
| Compiler rules of the library | `HMD007`, `HMD009`, `HMD010` | `HMD007`, `HMD008`, `HMD009`, `HMD010` |

**How to choose.**

1. The key lives longer than one method: neither of the two. Use `ProtectedSecret` or a `SecretVault`.
2. The method is `async` and the key is used after an `await`, or the key comes from an `ISecret`, or an API takes
   `byte[]`: `SafeByteArray`.
3. The size is not a constant, or it is more than some hundred bytes: `SafeByteArray`.
4. In all other cases: `SafeByteSpan` over `stackalloc`. It allocates nothing, and the compiler does not let the
   buffer leave the method.

**The same work in both forms.** A method that makes its key takes the stack:

```csharp
static void EncryptWithSubKey(
    IKeyDerivationFunction keyDerivationFunction, ReadOnlySpan<byte> inputKey, ReadOnlySpan<byte> label, ReadOnlySpan<byte> context,
    ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> plaintext, Span<byte> ciphertext, Span<byte> tag)
{
    using var subKey = new SafeByteSpan(stackalloc byte[32]);

    keyDerivationFunction.DeriveKey(inputKey, subKey, label, context); // the Span overload writes into the stack

    using var aes = new AesGcm(subKey.ReadOnlySpan, 16);

    aes.Encrypt(nonce, plaintext, ciphertext, tag);
} // subKey is wiped here
```

A method that gets its key from an `ISecret` takes the array, because the length comes at run time and the
interface writes into an array:

```csharp
static void Encrypt(ISecret secret, ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> plaintext, Span<byte> ciphertext, Span<byte> tag)
{
    using var key = SafeByteArray.Create(secret.Length);

    secret.Fill(key); // SafeByteArray converts to byte[]

    using var aes = new AesGcm(key.ReadOnlySpan, 16);

    aes.Encrypt(nonce, plaintext, ciphertext, tag);
} // key is wiped here
```

An `async` method whose key lives across an `await` takes the array too:

```csharp
static async Task<byte[]> EncryptAsync(ISecret secret, Stream input, int length, byte[] nonce, CancellationToken cancellationToken)
{
    using var key = SafeByteArray.Create(secret.Length);

    secret.Fill(key);

    var plaintext = new byte[length];

    await input.ReadExactlyAsync(plaintext, cancellationToken);

    var result = new byte[length + 16];

    using var aes = new AesGcm(key.ReadOnlySpan, 16);

    aes.Encrypt(nonce, plaintext, result.AsSpan(0, length), result.AsSpan(length));

    return result;
} // key is wiped here
```

**What the compiler says for the wrong form.** These three do not compile (.NET SDK 11):

```csharp
using var key = new SafeByteSpan(new byte[32]);
await input.ReadExactlyAsync(buffer, cancellationToken);
key.Buffer.Clear();
// CS4007: Instance of type 'DevOnBike.Heimdall.Primitives.SafeByteSpan' cannot be preserved across 'await' or 'yield' boundary.

private SafeByteSpan _key; // in a class
// CS8345: Field or auto-implemented property cannot be of type 'SafeByteSpan' unless it is an instance member of a ref struct.

using var key = new SafeByteSpan(stackalloc byte[32]);
secret.Fill(key);
// CS1503: Argument 2: cannot convert from 'DevOnBike.Heimdall.Primitives.SafeByteSpan' to 'byte[]'
```

The compiler gives no such help for `SafeByteArray`: a `SafeByteArray` in a field, in a return value or in a task
compiles. Inside the library the rules `HMD008` and `HMD010` refuse these shapes; in your code, a review must.

**What is the same.** Neither type has a lock, neither keeps a key out of a dump or out of the swap space while the
method runs, and a `new SafeByteSpan(span)` or a `new SafeByteArray(array)` over memory of the caller wipes that
memory: the wipe is then reliable only if that memory cannot move.

## `SecretBytes` (internal)

**The problem it solves.** Some methods must give a secret to their caller as `byte[]` (a shared secret, an
unwrapped key, the encoding of a private key). Such an array must also never move, and the tests must be able to see
every secret buffer of the library.

**Architecture.** One static class that makes every secret array of the library on the Pinned Object Heap:
`Allocate` for a buffer that a primitive writes into, `Own` for a new array of Bouncy Castle or of the platform (a
copy, then a wipe of the source), `Copy` for bytes of the caller. `SafeByteArray.Create` calls it too. Its `Observer`
gives each buffer to the tests at its allocation; `Tests/SecretWipeTests.cs` reads all buffers of one operation
after it and requires zeros in each buffer that the caller does not get. The library never sets the observer.

**When.** In the library only. Do not write `GC.AllocateArray(..., pinned: true)` in another place, and do not hold
a key in `new byte[n]`: the compiler rule `HMD006` reports a new ordinary array for a value that is a secret by its
name.

## `ProtectedSecret`

**The problem it solves.** A key that the application keeps between two uses is in memory for hours. During that
time a dump of the process must not hold it, a read past the end of a neighbour buffer must not reach it, and it
should not go to the swap space.

**Architecture.** The secret is in pages that the object gets from the operating system, outside the managed heap,
with a page without access on each side:

```
 lower addresses                                              higher addresses
+------------------+----------------------------------------+------------------+
| page, no access  | data pages ............... [ secret ]  | page, no access  |
+------------------+----------------------------------------+------------------+
                     the secret ends at the last byte of its pages
```

1. `Create` maps the pages, opens the data pages for a write, locks them in physical memory where the system allows
   it, and lets the caller write the secret. Then it closes the pages: by default they have no access at all.
2. `Expose` opens the pages for a read, gives a `ReadOnlySpan<byte>` to the reader and closes them when the last
   reader returns. A reader count under a lock makes that safe for several threads. The pages are never writable
   after `Create`.
3. `Dispose` wipes the pages and gives them back. A `Dispose` inside a read does not block: the wipe and the
   release come when the last reader returns. A `SafeHandle`
   with a critical finalizer wipes a secret that nobody disposed.

`Protection` says what the system gave. Each value is the result of a call that succeeded, not a request:

| Value | Meaning |
|---|---|
| `None` | The platform has no such pages, or the system refused them: the secret is in an array that never moves |
| `SystemPages` | The secret is in pages of the system, outside the managed heap |
| `GuardPages` | The page before and the page after have no access. A read or a write there stops the process |
| `NoAccessAtRest` | Between two uses no code of the process can read the pages |
| `LockedInMemory` | The pages do not go to the swap space or the page file |
| `ExcludedFromCoreDump` | Linux: the kernel leaves the pages out of a core dump that it writes |

What each platform gives (details and measurements: `docs/protected-secret-plan.md`):

| Platform | Default (`NoAccessAtRest = true`) | With `NoAccessAtRest = false` |
|---|---|---|
| Linux, 64-bit | pages, guard pages, no access at rest, dump mark, and the lock while the limit allows it | the same without "no access at rest" |
| Windows, 64-bit | pages, guard pages, no access at rest. No lock: Windows drops the lock of a page without access | pages, guard pages, and the lock while the working set allows it |
| macOS, 64-bit | pages, guard pages, no access at rest (not measured beyond the automatic tests) | pages, guard pages, lock |
| All others, and every 32-bit process | `None` | `None` |

**When.** Some keys with a long life. Each secret takes at least three pages of address space and one page of the
lock limit.

```csharp
// a new random key, used as the key of a cipher
using var key = ProtectedSecret.CreateRandom(32);

var aes = new MicrosoftAesGcm(DefaultRandom.Instance);
byte[] ciphertext = aes.Encrypt(key, data);
```

```csharp
// a key from a source, written directly into the pages: no array holds it on the way
using var key = ProtectedSecret.Create(32, stream, static (bytes, source) => source.ReadExactly(bytes));

// a use with a result; do not keep the span and do not copy it to memory that is not wiped
byte[] tag = key.Expose(message, static (keyBytes, m) => HMACSHA256.HashData(keyBytes, m));
```

```csharp
// refuse a secret that the system cannot protect as the application needs
var options = new ProtectedSecretOptions
{
    Required = SecretProtection.SystemPages | SecretProtection.NoAccessAtRest,
};

using var key = ProtectedSecret.CreateRandom(32, options); // InvalidOperationException where the system gives less
```

**Options** (`ProtectedSecretOptions`):

| Option | Default | Meaning |
|---|---|---|
| `Required` | `None` | The protections that the caller does not work without. `Create` throws `InvalidOperationException` when one is missing, and the secret is wiped first |
| `NoAccessAtRest` | `true` | `true`: no access between two uses, and each use changes the protection of the pages twice. `false`: the pages stay readable; one use costs some tens of nanoseconds, and a dump holds the secret |

**Limits.**

- It protects a key between two uses, not during one. A cipher that takes the key copies it into a wiped buffer.
- **The lock limit counts pages, and one secret takes one page.** Windows with its default working set locked 44
  secrets; `SetProcessWorkingSetSize` raises that (a minimum of 100 MB locked 20 000). Linux locked the limit
  divided by 4 KB: 16 secrets with the usual limit of 64 KB; `RLIMIT_MEMLOCK` or the capability `CAP_IPC_LOCK`
  raises that. A secret after the limit has no lock, and `Protection` shows it. For many keys use a `SecretVault`.
- Without a lock the page of a secret went to the swap space under memory pressure, also with no access at rest.
- On Windows and macOS a secret is without access at rest (the default) or locked, not both.
- Code that touches the pages outside a use stops the process with `AccessViolationException`, which no `catch`
  sees. That is the purpose of the pages. It is also what a reader does that keeps the span after it returns.
- Code in the process, a debugger and a process that may trace this one are not stopped. On Linux such a process
  reads a page without access through `/proc/<pid>/mem`.
- On Linux the two writers of a dump do opposite things: `createdump` of .NET leaves out a page without access and
  does not obey the dump mark, and the kernel obeys the mark and writes a page without access. The default has both.
- One use costs about 0.7 microseconds on Linux and 1.5 on Windows (measured).

## `SecretVault` and `SealedSecret`

**The problem it solves.** An application with a key per tenant or per user has thousands of keys. A
`ProtectedSecret` for each of them spends the lock limit after 16 to 44 keys and maps three pages per key.

**Architecture.** The vault turns the protection of N keys into the protection of one region:

```
 ordinary heap (in a dump, can go to swap)          pages of the system (ProtectedSecret)
+--------------------------------------------+     +-----------+------------------+-----------+
| record 1: salt | tag | ciphertext          |     | no access | pre-key, 16 KB   | no access |
| record 2: salt | tag | ciphertext          |     +-----------+------------------+-----------+
| ...                                        |       16 KB, once; no access between two uses;
| record N: salt | tag | ciphertext          |       locked on Linux while the limit allows it
+--------------------------------------------+
```

- The **pre-key** is 16 384 random bytes in one `ProtectedSecret`. The length is fixed (`SecretVault.PreKeySizeInBytes`);
  a caller does not choose it, so there is nothing to validate. It is the value of OpenSSH. A `ProtectedSecret` has no
  limit of one page: the pre-key takes four data pages. An attack that reads memory bit by bit with errors (Spectre,
  Rowhammer and similar) must read all 16 KB, and each wrong bit adds work for the attacker.
- A **record** is `salt (32 bytes) || tag (16 bytes) || ciphertext`, in an ordinary array. Each record has its own
  random salt. HKDF with SHA-512 over the whole pre-key and that salt gives an AES-256-GCM key and a nonce, and that
  pair encrypts this one record and nothing else.
- A **use** derives the key again (the pages of the pre-key are open for one SHA-512 pass over 16 KB), decrypts the
  record into a buffer that never moves, gives it to the reader and wipes the buffer and the derived key.
- The encryption is authenticated. A damaged record or a damaged pre-key is a `CryptographicException`, never a
  wrong key.

The model is the key shielding of OpenSSH (`sshkey_shield_private`: a pre-key of 16 KB, hashed to a cipher key at
each use). The differences: OpenSSH has one pre-key per key, in memory that is only left out of core dumps, and it
encrypts without authentication. Here one pre-key serves all secrets of the vault, it lies in pages without access
between two uses, and the encryption is authenticated. The secure heap of OpenSSL is another design (one locked
region that holds many keys without encryption); this library does not have it. Which of these statements were read
in the source of OpenSSH on 2027-01-02, and which are from knowledge of it, is in `docs/protected-secret-plan.md`,
section "Stage 3".

**When.** Many keys with a long life, each used some thousand times per second or less. Make one vault for the
application and dispose it last.

```csharp
// once, for the application
using var vault = SecretVault.Create();

// a new random key per tenant; each one is an ISecret
SealedSecret tenantKey = vault.SealRandom(32);

var aes = new MicrosoftAesGcm(DefaultRandom.Instance);
byte[] ciphertext = aes.Encrypt(tenantKey, data);
```

```csharp
// a key from a source: the delegate writes into a wiped buffer, and no other array holds the key
SealedSecret imported = vault.Seal(32, stream, static (bytes, source) => source.ReadExactly(bytes));

// a use with a result
byte[] tag = imported.Expose(message, static (keyBytes, m) => HMACSHA256.HashData(keyBytes, m));

imported.Dispose(); // lets the record go; the other secrets of the vault are not changed
```

```csharp
// refuse a vault whose pre-key the system cannot keep out of a dump
var vault = SecretVault.Create(new ProtectedSecretOptions
{
    Required = SecretProtection.SystemPages | SecretProtection.NoAccessAtRest,
});
```

**Limits.**

- During a use, for some tens of microseconds, the pre-key is in readable pages, and the derived key and the secret
  are in wiped buffers. A dump that is made in that window and holds the pre-key opens every secret of the vault,
  not only the one in use. The pages of the pre-key are open while a reader of any secret derives its key: at
  10 000 uses per second that is about a sixth of the time, and with several threads it can be all of the time.
- A dump between two uses holds only records where `vault.Protection` has `NoAccessAtRest` (measured on Windows and
  Linux; not on macOS). Without that value the dump holds the pre-key too: with `NoAccessAtRest = false`, and where
  `Protection` is `None` (the pre-key is then in an ordinary array that never moves). Pass `Required` to refuse a
  vault that the system cannot protect as you need.
- **On Windows and macOS the pre-key of a default vault has no memory lock.** There a secret is without access at
  rest or locked, not both, and the default is no access at rest. Under memory pressure the pre-key can then go to
  the page file, as the records can, and that file opens every key. `NoAccessAtRest = false` gives the lock and
  puts the pre-key into every dump. On Linux the default has both while the lock limit allows 16 KB.
- A record is not a format. The pre-key exists in this process only: a record cannot be stored, and another process
  or the same application after a restart cannot read it.
- The vault does not change its pre-key while it lives.
- `SealedSecret.Dispose` ends the secret for the API only. It lets the record go and does not wipe it. The record
  holds no readable secret, but until the vault is disposed or the memory is used again, whoever has the pre-key
  and a copy of the memory opens it. A sealed secret of a disposed vault cannot be read through the API
  (`ObjectDisposedException`).
- `Seal(ReadOnlySpan<byte>)` encrypts a copy. The bytes of the caller are the caller's to wipe.
- The longest secret is `SecretVault.MaxSecretLength` (the longest array of the runtime less 48 bytes).
- The platform must have AES-GCM (`PlatformNotSupportedException` otherwise).
- One use costs about 17 microseconds on Linux and 24 on Windows for a key of 32 bytes (measured), and a record
  takes 144 bytes of heap for such a key. That is some ten thousand uses per second on one thread.

## A read in a `using`: `SecretAccess`

**The problem it solves.** `Expose` takes a delegate, and the library opens and closes the secret around it. That
is the safe form, and it is awkward in three cases: two secrets at one time (one delegate inside the other), a
method with an early `return`, and a long method whose local variables the delegate must get through its state
argument.

**Architecture.** `ProtectedSecret.Open()` and `SealedSecret.Open()` return a `SecretAccess`: one open read, whose
`Dispose` ends it. It is the same read as `Expose`: the same reader count and the same pages for a
`ProtectedSecret`, the same decryption into a wiped buffer for a `SealedSecret`.

```csharp
using var signingKey = signing.Open();
using var wrappingKey = wrapping.Open();

if (message.IsEmpty)
{
    return null; // both reads end here
}

byte[] tag = HMACSHA256.HashData(signingKey.Span, message);
```

What the type does itself:

- It is a `ref struct`. It cannot be a field of a class, cannot be boxed, cannot be captured by a lambda and cannot
  live across an `await`, so the compiler keeps it on the stack of one method.
- A second `Dispose` does nothing, and a `Dispose` cannot end another read of the same secret. Each read of a
  `ProtectedSecret` has a ticket, and the secret ends a ticket once; each read of a `SealedSecret` has a buffer of
  its own. A copy of the value (`var other = access;`) is the same read and not a second one: the `Dispose` of one
  copy ends the read for all of them.
- The library keeps a `ProtectedSecret` alive while one of its reads is open. So the garbage collector never
  frees the pages under a span, also when the caller holds the span and nothing else.

**When.** Where a delegate is awkward. In every other place use `Expose`: there the library ends the read, and no
mistake of the caller can leave it open.

**Limits.** With this form the caller ends the read, and the compiler does not check that.

- **Without `Dispose` the read never ends, and no error shows it.** The pages of a `ProtectedSecret` stay readable
  for the whole process, the `Dispose` of that secret wipes nothing, because it waits for this read, and the
  secret is never collected (see above): its pages are lost until the process ends. The decrypted copy of a
  `SealedSecret` is never wiped.
- **`Span` is valid until `Dispose`, and a read of it after that is a defect whatever it gives.** For a
  `ProtectedSecret` without access at rest it is a span over pages without access: the read stops the process with
  `AccessViolationException`, which no `catch` sees. Where the pages stay readable between two uses
  (`NoAccessAtRest = false`, or `Protection` is `None`) it still gives the secret, until the secret is disposed;
  then it gives zeros, or memory that was freed and can belong to something else. For a `SealedSecret` it gives
  zeros. `ref struct` keeps the `SecretAccess` in its method, but not a span that the method returns.
- The value belongs to the thread that made it. Each thread opens a read of its own.
- A read allocates what `Expose` allocates: one wiped buffer for a `SealedSecret`, and for a `ProtectedSecret`
  nothing after the first read (its list of tickets grows only with the number of reads that are open at one
  time). The time of a read in this form was not measured.

The compiler rules of this repository cover the first two limits for the code of the library: `HMD007` reports a
`SecretAccess` without `using`, `HMD010` reports a `Span` that leaves the method of its `using`, and `HMD011`
reports a copy of the `Span` into an ordinary array or a `string`. A user of the package does not get these rules.

## Use from several threads

`ProtectedSecret`, `SecretVault` and `SealedSecret` are safe for use from several threads: every member can be
called at any time from any thread, with no lock of the caller. `SafeByteArray` and `SafeByteSpan` are not: they are
buffers for one method and have no lock.

| Type | From several threads | What that means |
|---|---|---|
| `ProtectedSecret` | safe | Several threads read at one time (`Expose`, `WriteSecretIntoBuffer`), and a reader can read again inside its read. The pages open for the first reader and close after the last one. `Dispose` from any thread, also several at one time, also inside a read: it returns at once, the wipe and the release come once, when the last reader returns, and a read that starts after it is an `ObjectDisposedException` |
| `SecretVault` | safe | Several threads seal and read at one time. Each call has buffers of its own for the derived key and the secret. `Dispose` during seals and reads: a call that races with it gives its result or an `ObjectDisposedException`, never another key and never the error of a damaged record |
| `SealedSecret` | safe | Several threads read one secret at one time, and each reader gets a buffer of its own. `Dispose` of one secret does not change the other secrets of the vault |
| `SafeByteArray` | not synchronized | A struct over one array. Two threads can read the array at one time, as every array. A `Dispose` on one thread wipes the array under a reader on another thread, and that reader then has a key of zeros. Keep it inside one method, as HMD008 and HMD010 require in the library |
| `SafeByteSpan` | one thread | The memory is the stack of one thread, and the type cannot leave it |
| `SecretAccess` | one thread | One open read on the stack of one method. The secret behind it is safe: each thread calls `Open()` for a read of its own, and the end of one read does not close the pages under another |
| `SecretBytes` (internal) | safe | Each call makes a new array and shares nothing |

What "safe" does not cover:

- **The reader is your code.** Several readers of one `ProtectedSecret` get a span over the same pages at one time.
  The span is read-only, so they cannot disturb each other, but what a reader does with its own state is its own
  matter.
- **A reader that does not return keeps the secret open.** The pages stay readable for all threads while one reader
  is inside, and a `Dispose` waits with the wipe for that reader. Keep a reader short, and do not block in it. The
  same holds for a `SecretAccess` that is not disposed.
- **`Protection` is the value of that moment.** A read of it needs no lock; the value can change when the system
  refuses a call at the end of a use.
- **The order of `Dispose` is yours.** Dispose the vault last: a sealed secret of a disposed vault cannot be read.

The evidence is the design (one lock and a reader count in `ProtectedSecret`; no shared buffer in the vault) and
the tests in `Tests/ProtectedSecretThreadTests.cs`, `Tests/SecretVaultThreadTests.cs` and
`Tests/SecretBufferThreadTests.cs`. A test of a race is evidence and not a proof: it shows that the defects it was
run against are found (each test fails for at least one defect that was put into the class), not that no
interleaving is wrong.

## The internal parts

| Type | Role |
|---|---|
| `SecretStore` | The place of one secret: `Bytes`, `Seal`, `Open`, `Close`, `Dispose`, `Protection`. `Allocate` chooses the pages or, where there are none, the array |
| `PageSecretStore` | The store on pages of the system. It holds the order of the calls: lock after the write access, and on Windows and macOS the lock is given back before the pages lose their access |
| `ArraySecretStore` | The store for a platform without such pages: an array of `SecretBytes`, `Protection` is `None` |
| `SecretPages` | A `SafeHandle` over one mapping: it maps, protects, locks, wipes and frees. One of the two files with `unsafe` code: it makes the span over the pages |
| `PageAccess` | `None`, `Read`, `ReadWrite` |
| `UnsafeNativeMethods` | Every call of the operating system that the library makes itself (`VirtualAlloc`, `VirtualProtect`, `VirtualLock`, `mmap`, `mprotect`, `mlock`, `madvise` and their opposites), as `LibraryImport` declarations in one class. The other file with `unsafe` code |
| `SecretReader<TState, TResult>` | The delegate of `Expose` with a result. The state argument lets a reader be `static`, so it captures nothing |

`unsafe` code is allowed in `SecretPages.cs` and `UnsafeNativeMethods.cs` and in no other file of the library.
`Tests/InteropBoundaryTests.cs` fails for a third file, and a change of one of the two gets an independent review.

## What none of these types do

- They do not protect a key from code that runs in the process. Such code asks for the key like every other caller.
- They do not protect a key during its use. The libraries that do the cryptography (the provider of the operating
  system, Bouncy Castle) make copies of a key in their own objects, and these types cannot reach those copies.
- They do not protect a key that the caller also holds in a `string`, in an array of their own or in a configuration
  object.
- They do not protect from an administrator of the machine, from a debugger, or from a copy of the whole machine (a
  snapshot, a hibernation file; the hibernation file was not measured).

A key that must be safe from these belongs outside the process: in a hardware module, a key service or a key store
of the operating system.

## Tests and measurements

| File | What it shows |
|---|---|
| `Tests/SecretMemoryTests.cs` | Each key buffer of the library is in memory that never moves |
| `Tests/SecretWipeTests.cs` | After each operation, also a failed one, every secret buffer that the caller does not get holds zeros |
| `Tests/ProtectedSecretTests.cs` | Behaviour, the reader count, and the state of the pages as the operating system reports it (Windows, Linux) |
| `Tests/ProtectedSecretDumpTests.cs` | Another process writes a full dump of the test process; the dump does not hold a secret at rest |
| `Tests/SecretVaultTests.cs` | Behaviour of the vault, the record against HKDF and AES-GCM computed by other calls, every damaged bit of a record, 20 000 secrets in one vault |
| `Tests/SecretVaultDumpTests.cs` | A full dump holds the records, and neither a sealed secret nor the pre-key |
| `Tests/InteropBoundaryTests.cs` | `unsafe` code and system calls are in two files only |
| `Tests/ProtectedSecretThreadTests.cs` | Several threads in every way to read at one time, `Dispose` from several threads, `Dispose` during reads of the real pages, secrets that several threads make at one time |
| `Tests/SecretVaultThreadTests.cs` | Several threads that seal and read at one time, `Dispose` of the vault during seals, the end of one secret beside the readers of the others |
| `Tests/SecretBufferThreadTests.cs` | Each thread gets buffers of its own from `SafeByteArray.Create` and `SecretBytes`; they never move, and a wipe touches one buffer only |
| `Tests/SecretAccessTests.cs` | A read in a `using` opens and closes the store once; a second `Dispose` and the `Dispose` of a copy do not end another read; a refused opening changes no count; a secret with an open read is not collected, and one without is; the copy of a sealed secret is wiped when the read ends |
| `Tests/Analyzers/PrimitivesAnalyzersTests.cs` | The compiler rules `HMD007` to `HMD011` report the wrong shapes of these types and stay silent on the correct ones |

## Compiler rules

The build of the library stops for these shapes (`Sources/Analyzers`, with the limits of each rule in its
`README.md`). The rules read the code of the library only; a user of the package does not get them, so the table
is also a list of what to look for in a review of code that uses these types.

| Rule | Shape | What happens without the rule |
|---|---|---|
| `HMD006` | `var key = new byte[32];` for a value that is a secret by its name | the garbage collector moves the array, and a wipe clears one copy of two |
| `HMD007` | `var key = SafeByteArray.Create(32);` or `var access = secret.Open();` without `using` | an exception before `Dispose` leaves the key in memory, or the secret open |
| `HMD008` | a `SafeByteArray` in a field or in a public signature | a copy of the struct is read after another copy was wiped: a key of zeros |
| `HMD009` | `new SafeByteArray(new byte[32])`, `secret.Fill(new byte[n])` | as `HMD006`, under a neutral name |
| `HMD010` | `using var key = ...; return key;`, `return access.Span;` and `return WorkAsync(key);` without `await` | the caller or the task works with zeros, or with a span over pages without access |
| `HMD011` | `secret.Expose(0, static (bytes, _) => bytes.ToArray())`, `access.Span.ToArray()` | the key is in an ordinary array, or in a `string`, that no code wipes |

The measurements behind the numbers of this file, with their dates, and what was not measured (macOS beyond the
automatic tests, a real Arm64 machine, a hibernation file, a page size other than 4 KB) are in
`docs/protected-secret-plan.md`.
