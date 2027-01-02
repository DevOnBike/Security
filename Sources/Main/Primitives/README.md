# Primitives: secrets in the memory of the process

The types in this directory are for a secret (a key, a token, a password) in the memory of the process. A `SecretVault`
keeps it between two uses so that a dump of the process does not hold it. `SafeByteArray` and `SafeByteSpan` hold it
inside one method and wipe it at the end. They are in the namespace `DevOnBike.Heimdall.Primitives`. "Primitives" is here the
.NET word for basic types. It does not mean a cryptographic primitive: the ciphers, signatures and key derivation
functions are in the other directories.

## Start here

```csharp
using DevOnBike.Heimdall.Primitives;

using var vault = SecretVault.Create();          // once, for the application

using SealedSecret key = vault.Seal(keyBytes);   // encrypts a copy of your bytes
CryptographicOperations.ZeroMemory(keyBytes);    // your bytes are yours to wipe

using SealedSecret fresh = vault.SealRandom(32); // or a new random key

byte[] box = aes.Encrypt(key, data);             // every cipher takes it as a key, and a signer as a private key

using var open = key.Open();                     // or read the bytes yourself
byte[] tag = HMACSHA256.HashData(open.Span, message);
```

That is the whole API for a secret that lives longer than one method:

| You call | It does |
|---|---|
| `SecretVault.Create()` | Makes a vault with a random master key in memory pages without access between two uses. It throws where the system cannot do that |
| `vault.Seal(bytes)` | Encrypts a copy of the secret. Any number of secrets |
| `vault.SealRandom(length)` | Makes a new random secret that you never hold yourself |
| `secret.Open()` | Decrypts the secret for one `using`; the end of the `using` wipes it. `Span` is the secret |
| `secret.Dispose()` | Ends this secret. The others stay |
| `vault.Dispose()` | Wipes the master key. After it no secret of the vault can be read |
| `vault.Protection` | Says what the system gave to the master key |

Two rules for you: **write `using` in front of `Open()`**, and **wipe the bytes that you gave to `Seal`**. Read
"[What none of these types do](#what-none-of-these-types-do)" before you rely on this.

## Contents

For a user of the library:

- [The problem](#the-problem)
- [Which type for which case](#which-type-for-which-case)
- [`SecretVault` and `SealedSecret`](#secretvault-and-sealedsecret): any number of secrets under one protected master key, with examples for ciphers, signatures and decryption
- [Two secrets in an ASP.NET Core application](#two-secrets-in-an-aspnet-core-application): the start, a request, the stop
- [An API key for another system](#an-api-key-for-another-system): a key that `HttpClient` sends, and that a dump between two requests does not show
- [Two PDF keys in a console application](#two-pdf-keys-in-a-console-application): two PFX files, and signatures with their keys from the vault
- [`SafeByteSpan`](#safebytespan): a secret on the stack, for one method
- [`SafeByteArray`](#safebytearray): a secret in an array that never moves, for one method
- [`SafeByteSpan` or `SafeByteArray`](#safebytespan-or-safebytearray): the differences, side by side
- [Use from several threads](#use-from-several-threads)
- [What none of these types do](#what-none-of-these-types-do)

For a person who works on the library:

- [`ProtectedSecret`](#protectedsecret-internal) (internal): the pages that hold the master key
- [`SecretBytes`](#secretbytes-internal) (internal): the one place that allocates wiped arrays
- [The other internal parts](#the-other-internal-parts)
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

The public types answer these defects in two steps:

| Defect | `SafeByteSpan`, `SafeByteArray` | `SealedSecret` in a `SecretVault` |
|---|---|---|
| A move leaves a copy | no move (stack, or Pinned Object Heap) | no move: a use decrypts into a buffer that never moves |
| No wipe | wiped by `Dispose` | the buffers of each use are wiped; the master key is wiped with the vault |
| A dump holds the key | yes, while the method runs | not before the first use and not between two reads: the dump holds the encrypted record (measured on Windows and Linux). An algorithm can keep a copy of a private key that it used (see the two tables below) |
| The page file holds the key | possible | it can hold the encrypted record, and the master key unless that has a memory lock (see the limits) |
| Cost of one use | none, or one small allocation | 17 to 30 microseconds |
| How many | any | any |

## Which type for which case

| The case | Use |
|---|---|
| A secret that the application keeps between two uses: one master key, or a key per tenant, per user, per session | one `SecretVault`, and a `SealedSecret` for each |
| Key bytes that live inside one method, with a small fixed size | `SafeByteSpan` over `stackalloc` |
| Key bytes that live inside one method, with a size that is known at run time, or that an API wants as `byte[]` | `SafeByteArray.Create(length)` |
| A secret that is used more than some ten thousand times per second on one thread | open it once for a group of operations (one `using` around the loop): it is then in readable memory for that time |
| A key that must be safe from an administrator, from code in the process, or from a copy of the machine | none of these: a hardware module, a key service or a key store of the operating system |

## `SecretVault` and `SealedSecret`

**The problem it solves.** An application with a key per tenant or per user has thousands of keys, and they live for
hours. The operating system protects memory in pages and limits what it locks: a page of its own for each key ended
after 16 to 44 locked keys in the measurements.

**Architecture.** The vault turns the protection of N secrets into the protection of one region:

```
 ordinary heap (in a dump, can go to swap)          pages of the system
+--------------------------------------------+     +-----------+-------------------+-----------+
| record 1: salt | tag | ciphertext          |     | no access | master key, 16 KB | no access |
| record 2: salt | tag | ciphertext          |     +-----------+-------------------+-----------+
| ...                                        |       16 KB, once; no access between two uses;
| record N: salt | tag | ciphertext          |       locked on Linux while the limit allows it
+--------------------------------------------+
```

- The **master key** is 16 384 random bytes. The length is fixed and is the value of OpenSSH, so there is nothing to
  choose. An attack that reads memory bit by bit with errors (Spectre, Rowhammer and similar) must read all 16 KB,
  and each wrong bit adds work for the attacker.
- A **record** is `salt (32 bytes) || tag (16 bytes) || ciphertext`, in an ordinary array. Each record has its own
  random salt. HKDF with SHA-512 over the whole master key and that salt gives an AES-256-GCM key and a nonce, and
  that pair encrypts this one record and nothing else.
- A **use** derives the key again (the pages of the master key are open for one SHA-512 pass over 16 KB), decrypts the
  record into a buffer that never moves, and wipes that buffer and the derived key at its end.
- The encryption is authenticated. A damaged record or a damaged master key is a `DamagedSecretException`, never a
  wrong key.

The model is the key shielding of OpenSSH (`sshkey_shield_private`: 16 KB of random bytes, hashed to a cipher key at
each use; OpenSSH calls them the pre-key). The differences: OpenSSH has one pre-key per key, in memory that is only
left out of core dumps, and it encrypts without authentication. Here one master key serves all secrets of the vault,
it lies in pages without access between two uses, and the encryption is authenticated. Which of these statements
were read in the source of OpenSSH on 2027-01-02, and which are from knowledge of it, is in
`docs/protected-secret-plan.md`, section "Stage 3".

**Examples.**

```csharp
// a key from a file: no ordinary array holds it on the way into the vault. bufferSize: 0 is necessary, because
// File.OpenRead keeps a copy of a small file in an array of the stream
using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read, bufferSize: 0);
using var buffer = SafeByteArray.Create(32);

stream.ReadExactly(buffer.Span);

using SealedSecret key = vault.Seal(buffer); // buffer is wiped at the end of its using
```

```csharp
// two secrets at one time, and an early return: each using ends its read
using var signingKey = signing.Open();
using var wrappingKey = wrapping.Open();

if (message.IsEmpty)
{
    return null;
}

return HMACSHA256.HashData(signingKey.Span, message);
```

```csharp
// a signature: the signer (ISigner) opens the private key for the time of this call and wipes its buffer. Seal the
// bytes that the key generators give (PKCS#8, in DER)
using SealedSecret privateKey = vault.Seal(keyPair.Private.Content);

keyPair.Private.Dispose(); // wipes the bytes that were sealed

byte[] signature = signer.CreateSignature(data, privateKey);
```

`HssSigner` has no such overload: each signature of HSS/LMS changes the private key, and a sealed secret does not
change. `PqcEnvelopedCryptoService` takes its keys as key objects only.

```csharp
// the private keys of a recipient: a KEM (IKeyDecapsulator) and the hybrid scheme (IHybridDecryptor) take them in the
// same way, as the PKCS#8 bytes of the key generators
using SealedSecret classicalKey = vault.Seal(ecKeyPair.Private.Content);
using SealedSecret mlKemKey = vault.Seal(mlKemKeyPair.Private.Content);

ecKeyPair.Private.Dispose(); // wipes the bytes that were sealed
mlKemKeyPair.Private.Dispose();

byte[] sharedSecret = kem.Decapsulate(mlKemKey, encapsulation); // overwrite it after use
byte[] plaintext = new HybridDecryptor(kem).Decrypt(ciphertext, classicalKey, mlKemKey);
```

The vault keeps a key that comes from outside (a file, a key service) out of a dump until its first use. A key that was
generated in the same process, as in this example, can have left copies at its generation. After a use the copies count
that the algorithm made in its own objects, and this library cannot wipe them:

| Part of the key in a full dump after the call | Windows | Linux (glibc and musl) |
|---|---|---|
| ML-KEM-768 with `MicrosoftMlKemEncapsulation` | the seed, in 8 of 8 | 0 of 24 |
| ML-KEM-768 with `MlKemEncapsulation` (Bouncy Castle) | 2 of 2 | 18 of 18 |
| The EC key of `HybridDecryptor`, with each of the two KEM classes (this half is always Bouncy Castle) | 10 of 10 | 36 of 36 |
| The X25519 key of `HybridDecryptor`, with `MlKemEncapsulation` | 2 of 2 | 18 of 18 |
| A sealed key that was only opened (the control) | 0 of 8 | 0 of 18 |

Measured on 2027-01-02 by hand, with programs that are not in this repository: 1 to 20 calls in a process that did other
work on four threads, one dump per process, .NET 10 and 11 on Windows 11, .NET 11 on Linux. On Windows the platform
itself keeps the seed, and the seed is the whole key: the import of a raw seed left it too, in 6 of 6. After a forced full
garbage collection none of 18 dumps on Linux held the copies of Bouncy Castle, but a program does not know when such a
collection comes. So take `MicrosoftMlKemEncapsulation` on Linux where the system has ML-KEM, and a hardware module or a
key service where a dump after a use must not show the key.

```csharp
// an API that wants the key as byte[], such as PrivateKeyFactory of Bouncy Castle: fill a buffer that its using
// wipes. Do not write open.Span.ToArray(): nobody wipes that array
using var bytes = SafeByteArray.Create(key.Length);

key.Fill(bytes); // needs: using Microsoft.AspNetCore.DataProtection;

AsymmetricKeyParameter parameters = PrivateKeyFactory.CreateKey(bytes);
```

```csharp
// a password: take it as characters that you can wipe (char[]). A string stays in memory until it is collected, and
// nobody can wipe it
using var utf8 = SafeByteArray.Create(Encoding.UTF8.GetByteCount(passwordCharacters));

Encoding.UTF8.GetBytes(passwordCharacters, utf8.Span);

using SealedSecret password = vault.Seal(utf8);

Array.Clear(passwordCharacters);
```

**What `Open()` gives.** A `SecretAccess`: one open read, with `Span`, `Length` and `Dispose()`.

- Without `Dispose` the decrypted copy is never wiped, and no error shows that. Write `using`.
- After `Dispose` the span reads zeros. Do not return it and do not keep it.
- It is a `ref struct`: it cannot be a field of a class, cannot be boxed, cannot be captured by a lambda and cannot
  live across an `await`. In an `async` method, open the secret after the `await`.
- A second `Dispose` does nothing. A copy of the value is the same read. Each `Open()` has a buffer of its own, so the
  end of one read changes no other read.

**The one option.** `SecretVaultOptions.Required` names the protections that the master key must have. `Create` throws
`SecretProtectionException` when the system does not give one of them.

| `Required` | Meaning |
|---|---|
| default (`SystemPages`, `NoAccessAtRest`) | A dump between two uses does not hold the master key. Windows, Linux and macOS give this to a 64-bit process. For a core dump of the Linux kernel see the limits |
| `None` | Take what the system gives. A 32-bit process and every other platform have no such pages: the master key is then in an array that never moves, and every dump holds it. Read `vault.Protection` |
| `LockedInMemory` | The master key does not go to the page file. Linux gives it together with the default, while its limit on locked memory allows 16 KB. On Windows and macOS the pages are then readable between two uses, and a dump holds the master key |
| `LockedInMemory`, `NoAccessAtRest` | Both. Windows and macOS refuse this |
| the default and `ExcludedFromCoreDump` | For Linux only: refuse a kernel that does not accept the mark. Windows and macOS always refuse this |

The system limits locked memory. On Linux `RLIMIT_MEMLOCK` or the capability `CAP_IPC_LOCK` raises the limit, and on
Windows `SetProcessWorkingSetSize` does.

`Protection` says what the system gave. Each value is the result of a call that succeeded, not a request:

| Value | Meaning |
|---|---|
| `None` | The platform has no such pages, or the system refused them: an array that never moves |
| `SystemPages` | Pages of the system, outside the managed heap |
| `GuardPages` | The page before and the page after have no access. A read or a write there stops the process |
| `NoAccessAtRest` | The pages have no access between two uses: a read of them stops the process |
| `LockedInMemory` | The pages do not go to the swap space or the page file |
| `ExcludedFromCoreDump` | Linux: the kernel leaves the pages out of a core dump that it writes |

**Limits.**

- While a secret is sealed or opened, for some tens of microseconds, the master key is in readable pages. A dump that
  is made in that window opens every secret of the vault. At 10 000 uses per second the window is about a sixth of the
  time, and with several threads it can be all of the time.
- A secret that you opened is readable until its `Dispose`, and a dump holds that one secret for so long. Keep the
  `using` short.
- Linux has two kinds of dump. The tools of .NET (`createdump`, `dotnet-dump`) leave out a page without access. A core
  dump that the kernel writes does not: it leaves out a page with a mark. The vault asks for that mark always, and
  `Protection` has `ExcludedFromCoreDump` where the kernel accepted it.
- **On Windows and macOS the master key of a default vault has no memory lock.** Under memory pressure it can go to the
  page file, as the records can, and that file then opens every secret.
- A record is not a format. The master key exists in this process only: a sealed secret cannot be stored, and another
  process or the same application after a restart cannot read it.
- The vault does not change its master key while it lives.
- `SealedSecret.Dispose` lets the record go and does not wipe it. The record holds no readable secret, but until the
  vault is disposed or the memory is used again, whoever has the master key and a copy of the memory opens it.
- The platform must have AES-GCM (`UnsupportedPlatformException` otherwise).
- One use costs about 17 microseconds on Linux and 29 on Windows for a key of 32 bytes (measured), and a record
  takes 144 bytes of heap for such a key. That is some ten thousand uses per second on one thread.

## Two secrets in an ASP.NET Core application

The application keeps two secrets from its start to its stop: an AES key, and the secret with which a partner signs its
webhooks. One class holds both. Its constructor reads them, and its `Dispose` ends them.

```csharp
using System.Security.Cryptography;
using System.Text;
using DevOnBike.Heimdall.Primitives;

public sealed class AppSecrets : IDisposable
{
    private readonly SecretVault _vault = SecretVault.Create();

    public SealedSecret DataKey { get; }       // an AES key of 32 bytes
    public SealedSecret WebhookSecret { get; } // the key of an HMAC

    public AppSecrets(IConfiguration configuration)
    {
        // the configuration holds the paths of the two files, not the secrets: a value of the configuration is a
        // string, and nobody can wipe a string
        DataKey = SealFile(configuration["Secrets:DataKeyFile"]!);
        WebhookSecret = SealFile(configuration["Secrets:WebhookFile"]!);
    }

    public bool IsFromPartner(byte[] body, string signature)
    {
        using var open = WebhookSecret.Open(); // the secret is readable from here to the end of the method

        var expected = Convert.ToHexStringLower(HMACSHA256.HashData(open.Span, body));

        return CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(expected), Encoding.UTF8.GetBytes(signature));
    }

    public void Dispose() => _vault.Dispose(); // wipes the master key: nobody opens the two secrets after it

    private SealedSecret SealFile(string path)
    {
        // bufferSize: 0, because File.OpenRead keeps a copy of a small file in an ordinary array of the stream
        using var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read, bufferSize: 0);
        using var buffer = SafeByteArray.Create((int)file.Length);

        file.ReadExactly(buffer.Span);

        return _vault.Seal(buffer); // encrypts a copy; the using wipes the buffer
    }
}
```

```csharp
using DevOnBike.Heimdall.Cryptography;
using DevOnBike.Heimdall.Cryptography.Abstractions;
using DevOnBike.Heimdall.Randomization;

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddSingleton<AppSecrets>(); // the container makes the object, so the container disposes it
builder.Services.AddSingleton<IAesGcm>(_ => new MicrosoftAesGcm(new DefaultRandom()));

var app = builder.Build();

app.Services.GetRequiredService<AppSecrets>(); // a missing or empty file stops the start, and not the first request

app.MapPost("/encrypt", async (HttpRequest request, AppSecrets secrets, IAesGcm aes) =>
{
    var body = await ReadAsync(request);

    return Results.Bytes(aes.Encrypt(secrets.DataKey, body)); // a cipher opens the key itself, for this call
});

app.MapPost("/webhook", async (HttpRequest request, AppSecrets secrets) =>
{
    var body = await ReadAsync(request); // first the await, then the open read

    return secrets.IsFromPartner(body, request.Headers["X-Signature"].ToString()) ? Results.Ok() : Results.Unauthorized();
});

app.Run();

static async Task<byte[]> ReadAsync(HttpRequest request)
{
    using var copy = new MemoryStream();

    await request.Body.CopyToAsync(copy);

    return copy.ToArray();
}
```

| Moment | The two secrets in the memory of the process |
|---|---|
| Between two uses | Two encrypted records, and the master key in pages without access |
| During a use | One decrypted copy of the secret in use, until the end of `Encrypt` or of the `using`. The platform makes copies in its own objects for the cipher and the HMAC; the library does not wipe those. For some tens of microseconds the master key is readable too (see the limits above) |
| After a normal stop (Ctrl+C, SIGTERM, `StopApplication`) | `app.Run()` disposes the container, the container disposes `AppSecrets`, and the vault wipes its master key. A use after that is an `ObjectDisposedException` |
| After a crash or a forced stop | `Dispose` does not run, and the system takes the memory back. For a dump of the crash the first two rows hold |

- `AddSingleton(new AppSecrets(...))` is not the same: the container does not dispose an object that it did not make.
- The files hold the bytes of the secrets and nothing else. A text file often ends with a line break, and that byte is
  then a part of the secret.
- The vault does not protect the files. That is the work of their access rights, or of the store that supplies them.

## An API key for another system

The application calls a payment system with an API key, for its whole life. When the process crashes, or when somebody
makes a dump for the support, the dump leaves the machine. It may hold the API key encrypted, and not readable.

The vault does its part: between two uses the dump holds the encrypted record, and not the master key that opens it. The
use of the key needs care, because `HttpClient` takes the value of a header as a `string` only, and nobody can wipe a
`string`. So `HttpClient` gets a placeholder: a random text that is not a secret. A stream under `HttpClient` writes the
real key in its place, directly before TLS encrypts the request:

```
HttpClient writes      X-Api-Key: placeholder-7f3a...     a string; the dump can show it
ApiKeyStream changes   X-Api-Key: <the real key>          one buffer, wiped after the write
TLS sends              (encrypted)
```

```csharp
using System.Text;
using DevOnBike.Heimdall.Primitives;

public sealed class PaymentGateway : IDisposable
{
    private readonly SecretVault _vault = SecretVault.Create();
    private readonly SealedSecret _apiKey; // encrypted, for the life of the application
    private readonly HttpClient _http;

    public PaymentGateway(IConfiguration configuration)
    {
        var address = new Uri(configuration["Gateway:Url"]!);

        if (address.Scheme != Uri.UriSchemeHttps)
        {
            throw new InvalidOperationException("The API key goes through TLS only.");
        }

        _apiKey = SealFile(configuration["Gateway:ApiKeyFile"]!);

        var placeholder = "placeholder-" + Guid.NewGuid().ToString("N"); // not a secret: HttpClient sees this, and not the key

        var handler = new SocketsHttpHandler
        {
            AllowAutoRedirect = false, // the key goes to this one host only
            PlaintextStreamFilter = (context, _) => ValueTask.FromResult<Stream>(
                new ApiKeyStream(context.PlaintextStream, Encoding.ASCII.GetBytes(placeholder), _apiKey))
        };

        _http = new HttpClient(handler) { BaseAddress = address };
        _http.DefaultRequestHeaders.Add("X-Api-Key", placeholder);
    }

    public Task<HttpResponseMessage> PayAsync(HttpContent order) => _http.PostAsync("/payments", order);

    public void Dispose()
    {
        _http.Dispose();
        _vault.Dispose(); // wipes the master key
    }

    private SealedSecret SealFile(string path)
    {
        using var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read, bufferSize: 0);
        using var buffer = SafeByteArray.Create((int)file.Length);

        file.ReadExactly(buffer.Span);

        return _vault.Seal(buffer);
    }
}
```

```csharp
using DevOnBike.Heimdall.Primitives;

public sealed class ApiKeyStream(Stream tls, byte[] placeholder, SealedSecret key) : Stream
{
    public override async ValueTask WriteAsync(ReadOnlyMemory<byte> bytes, CancellationToken cancellationToken = default)
    {
        var at = bytes.Span.IndexOf(placeholder);

        if (at < 0)
        {
            await tls.WriteAsync(bytes, cancellationToken);

            return;
        }

        using var real = SafeByteArray.Create(bytes.Length - placeholder.Length + key.Length); // wiped after the write

        bytes.Span[..at].CopyTo(real.Span);
        bytes.Span[(at + placeholder.Length)..].CopyTo(real.Span[(at + key.Length)..]);

        using (var open = key.Open()) // not across the await: the key is copied, and this read ends
        {
            open.Span.CopyTo(real.Span[at..]);
        }

        await tls.WriteAsync((byte[])real, cancellationToken);
    }

    public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) => tls.ReadAsync(buffer, cancellationToken);
    public override Task FlushAsync(CancellationToken cancellationToken) => tls.FlushAsync(cancellationToken);

    public override bool CanRead => true;
    public override bool CanWrite => true;
    public override bool CanSeek => false;
    public override long Length => throw new NotSupportedException();
    public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
    public override void Flush() => throw new NotSupportedException();
    public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
    public override void SetLength(long value) => throw new NotSupportedException();

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            tls.Dispose();
        }

        base.Dispose(disposing);
    }
}
```

```csharp
var builder = WebApplication.CreateBuilder(args);

builder.Services.AddSingleton<PaymentGateway>();

var app = builder.Build();

app.Services.GetRequiredService<PaymentGateway>(); // a missing or empty file stops the start

app.MapPost("/pay", async (HttpRequest request, PaymentGateway gateway) =>
{
    using var answer = await gateway.PayAsync(new StreamContent(request.Body));

    return Results.StatusCode((int)answer.StatusCode);
});

app.Run();
```

What a full dump of the process held after the requests, with a search for the readable API key:

| How the key goes to the other system | Readable copies of the key in the dump |
|---|---|
| The usual way, `request.Headers.Add("X-Api-Key", key)`, 10 requests | 10 or 11 strings, and one or two more in a buffer |
| The placeholder, as above, 21 requests | none |
| No key: an HMAC of the request, made with `open.Span`, 10 requests | none |

Measured on 2027-01-02 on Windows (.NET 10 and 11) and on Linux (.NET 11), by hand; no test of this repository repeats it.

- During a request the key is readable in one buffer, until the write ends. A dump of that moment holds it.
- If the other system takes an HMAC of the request in place of the key, use that. It needs no placeholder:
  `HMACSHA256.HashData(open.Span, body)`.
- The stream is for HTTP/1.1, which is the version that `HttpClient` uses when you do not set another one, and for the
  `async` methods. With HTTP/2 the changed length breaks the connection. The synchronous `Send` throws
  `NotSupportedException`.
- Where the stream does not find the placeholder, the placeholder goes out, and the other system refuses the request. The key does
  not go out by mistake.
- The file holds the key and nothing else. A line break at its end would become a part of the header.

## Two PDF keys in a console application

The program holds two private keys from its start to its end: one signs invoices, the other signs contracts. It waits
for commands for hours, and it uses a key for some milliseconds at each command. `PdfSigningOptions.PrivateKey` takes
the key from the vault, and the certificate has its public part only:

```csharp
using DevOnBike.Heimdall.Certificates;
using DevOnBike.Heimdall.Exceptions;
using DevOnBike.Heimdall.PdfSigning;
using DevOnBike.Heimdall.Primitives;

// the start: the two keys go from their PFX files into the vault
var reader = new MicrosoftPfxReader();

using var vault = SecretVault.Create();
using var password = SealFile(vault, "pfx-password.txt"); // UTF-8, and no line break at its end
using var invoice = reader.Read("invoice.pfx", password, vault);
using var contract = reader.Read("contract.pfx", password, vault);

password.Dispose(); // no more files to read

var signer = new MicrosoftPdfSigner();
var invoices = new PdfSigningOptions { Certificate = invoice.Certificate, PrivateKey = invoice.PrivateKey, AdditionalCertificates = invoice.AdditionalCertificates };
var contracts = new PdfSigningOptions { Certificate = contract.Certificate, PrivateKey = contract.PrivateKey, AdditionalCertificates = contract.AdditionalCertificates };

Console.WriteLine("invoice <file> | contract <file> | an empty line ends the program");

// the work: between two commands the keys are encrypted
while (Console.ReadLine() is { Length: > 0 } line)
{
    switch (line.Split(' ', 2))
    {
        case ["invoice", var file]:
            Sign(file, invoices);
            break;

        case ["contract", var file]:
            Sign(file, contracts);
            break;

        default:
            Console.WriteLine("unknown command");
            break;
    }
}

// the end: each using runs, and the vault wipes its master key

void Sign(string file, PdfSigningOptions options)
{
    try
    {
        signer.Sign(file, file + ".signed.pdf", options); // the signer opens the key, signs, and releases it

        Console.WriteLine($"{file}.signed.pdf");
    }
    catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or MalformedPdfException or UnsupportedPdfException)
    {
        Console.WriteLine($"{file}: {exception.Message}"); // a wrong file does not end the program
    }
}

static SealedSecret SealFile(SecretVault vault, string path)
{
    using var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read, bufferSize: 0);
    using var buffer = SafeByteArray.Create((int)file.Length);

    file.ReadExactly(buffer.Span);

    return vault.Seal(buffer);
}
```

**Why `IPfxReader` and not `X509CertificateLoader.LoadPkcs12`?** The loader of .NET makes a certificate with a key object,
and that leaves copies of the private key in ordinary memory. So does each other ready-made way that was measured. How
often a search found the private exponent (RSA) or the private number (EC) in one full dump, after 24 reads of one file:

| How the PFX is read | Windows, RSA / EC | Linux, glibc, RSA / EC | Linux, musl, RSA / EC |
|---|---|---|---|
| `X509CertificateLoader.LoadPkcs12` | 165 / 140 | 20 / 8 | 51 / 6 |
| `Pkcs12Info`, then an import of the key, its export and `Seal` | 48 / 72 | 91 / 56 | 116 / 54 |
| `Pkcs12Store` of Bouncy Castle, the export of the key and `Seal` | 168 / 168 | 168 / 168 | 168 / 168 |
| `MicrosoftPfxReader` or `BouncyCastlePfxReader` | 0 / 0 | 0 / 0 | 0 / 0 |

Measured on 2027-01-02 by hand with .NET 11.0.1, in processes that did other work at the same time. The first three rows are
one dump per cell. The last row is zero in each of 128 dumps: for each key type 32 on Windows (.NET 10 and 11), 16 on glibc and
16 on musl, half of them with each reader.
`Tests/Certificates/PfxKeyDumpTests.cs` repeats the last row for an RSA key on Windows and Linux. The readers decrypt the key into a buffer
of this library, which is wiped, and make no key object of it.

What a reader does not protect:

- **A file is no proof that its sender has the private key of the certificate.** The reader compares the public key of the
  certificate with the one that the file states for the key. Where a file is the identity of somebody, sign something
  with the key and verify it with the certificate.
- **The file and its password together are the private key.** The libraries can keep a key that they derived from the
  password, and it opens the file. Do not keep the bytes of the file in memory; the overload with a path wipes its buffer.
- The password must come into the vault too. `SealFile` above reads it from a file, whose access rights protect it.
- The certificate has its public part only. An API that wants a certificate with its private key, such as the TLS server of
  ASP.NET Core, cannot take the key from the vault.

A PFX file is not needed when the key can stay in the key store of the system or in a hardware token: give the signer
the certificate alone, and the key never comes into the memory of the program as bytes.

Why not `CopyWithPrivateKey`, which joins a certificate and a key? It leaves copies of an RSA key in ordinary memory on
each system that was measured. What `PrivateKey` gives depends on the system. In how many full dumps a search found the
private key, after 1 to 40 signatures (one process per dump):

| The key goes to the signer as | Windows | Linux, glibc | Linux, glibc, with the setting below | Linux, musl (Alpine) |
|---|---|---|---|---|
| `PrivateKey`, RSA, `MicrosoftPdfSigner` | 0 of 32 | 25 of 28 | 0 of 24 | 16 of 16 |
| `PrivateKey`, EC, `MicrosoftPdfSigner` | 5 of 24 | 0 of 20 | 0 of 12 | 7 of 8 |
| a certificate from `CopyWithPrivateKey`, RSA | 6 of 6 | 8 of 8 | 8 of 8 | 8 of 8 |

Measured on 2027-01-02 by hand, with programs that are not in this repository: Windows with .NET 10 and 11, Linux with
.NET 11 (glibc 2.43). The Linux processes, and half of the Windows ones for `PrivateKey`, did other work at the same
time, as a server does. On Linux a small process that only signs did not show the RSA key (0 of 52), probably because it
used the released memory again at once: do not take such a measurement as proof.
`Tests/PdfSigning/PdfSigningKeyDumpTests.cs` repeats the first row on Windows, and on glibc with the setting.

- **On Windows use an RSA key and `MicrosoftPdfSigner`.** The import of an EC key by .NET sometimes leaves a copy, and
  the library cannot wipe it.
- **On Linux take an image with glibc and start the program with this variable:**
  `GLIBC_TUNABLES=glibc.malloc.perturb=165:glibc.malloc.tcache_count=0`. OpenSSL releases memory with the key in it, and
  the first part makes glibc overwrite memory when it is released. The second part turns off the cache of each thread,
  which takes blocks up to 1032 bytes before they are overwritten. Each allocation of native memory then costs more time;
  measure your program. The 0 of 20 for an EC key without the setting is not a property to rely on: an import and a
  signature with no other call of the signer left that key in 12 of 12 dumps. musl ignores the variable.
- `BouncyCastlePdfSigner` takes the option too, and Bouncy Castle keeps the key in objects that nobody wipes: a dump
  holds it on each system.
- During a signature the key is in the memory of the platform, and a dump of that moment holds it.
- Ctrl+C ends a console program without the `using` statements: the vault does not wipe its master key, and the system
  takes the memory back.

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
  signature. For a key that lives longer than one method use a `SecretVault`.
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

1. The key lives longer than one method: neither of the two. Use a `SecretVault`.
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

## Use from several threads

`SecretVault` and `SealedSecret` are safe for use from several threads: every member can be called at any time from any
thread, with no lock of the caller. `SafeByteArray` and `SafeByteSpan` are not: they are buffers for one method and
have no lock.

| Type | From several threads | What that means |
|---|---|---|
| `SecretVault` | safe | Several threads seal and read at one time. Each call has buffers of its own for the derived key and the secret. `Dispose` during seals and reads: a call that races with it gives its result or an `ObjectDisposedException`, never another key and never the error of a damaged record |
| `SealedSecret` | safe | Several threads read one secret at one time, and each read gets a buffer of its own. `Dispose` of one secret does not change the other secrets of the vault |
| `SecretAccess` | one thread | One open read on the stack of one method. Each thread calls `Open()` for a read of its own |
| `SafeByteArray` | not synchronized | A struct over one array. Two threads can read the array at one time, as every array. A `Dispose` on one thread wipes the array under a reader on another thread, and that reader then has a key of zeros. Keep it inside one method, as HMD008 and HMD010 require in the library |
| `SafeByteSpan` | one thread | The memory is the stack of one thread, and the type cannot leave it |
| `ProtectedSecret` (internal) | safe | Several threads read at one time, and a reader can read again inside its read. The pages open for the first reader and close after the last one. `Dispose` from any thread, also inside a read: it returns at once, the wipe and the release come once, when the last reader returns, and a read that starts after it is an `ObjectDisposedException` |
| `SecretBytes` (internal) | safe | Each call makes a new array and shares nothing |

What "safe" does not cover:

- **The order of `Dispose` is yours.** Dispose the vault last: a sealed secret of a disposed vault cannot be read.
- **`Protection` is the value of that moment.** A read of it needs no lock; the value can change when the system
  refuses a call at the end of a use.

The evidence is the design (one lock and a reader count in `ProtectedSecret`; no shared buffer in the vault) and
the tests in `Tests/ProtectedSecretThreadTests.cs`, `Tests/SecretVaultThreadTests.cs` and
`Tests/SecretBufferThreadTests.cs`. A test of a race is evidence and not a proof: it shows that the defects it was
run against are found (each test fails for at least one defect that was put into the class), not that no
interleaving is wrong.

## What none of these types do

- They do not protect a key from code that runs in the process. Such code asks for the key like every other caller.
- They do not protect a key during its use, and often not after it. The libraries that do the cryptography (the provider of the operating
  system, Bouncy Castle) make copies of a key in their own objects, and these types cannot reach those copies.
- They do not protect a secret that the caller also holds in a `string`, in an array of their own or in a configuration
  object. Wipe the bytes that you gave to `Seal`. A `string` cannot be wiped.
- They do not store a secret. A sealed secret ends with its process.
- They do not protect from an administrator of the machine, from a debugger or another process that may trace this one
  (on Linux it reads a page without access through `/proc/<pid>/mem`), or from a copy of the whole machine (a
  snapshot, a hibernation file; the hibernation file was not measured).

A key that must be safe from these belongs outside the process: in a hardware module, a key service or a key store
of the operating system.

## `ProtectedSecret` (internal)

A user of the library does not see this type since 2027-01-02 (owner's decision, before the first release that has it).
The vault gives the same protection for any number of secrets. And a span over pages that closed stops the process,
which a user of the vault cannot cause: the span of a `SealedSecret` is over an ordinary buffer.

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

What each platform gives (details and measurements: `docs/protected-secret-plan.md`):

| Platform | Default (`NoAccessAtRest = true`) | With `NoAccessAtRest = false` |
|---|---|---|
| Linux, 64-bit | pages, guard pages, no access at rest, dump mark, and the lock while the limit allows it | the same without "no access at rest" |
| Windows, 64-bit | pages, guard pages, no access at rest. No lock: Windows drops the lock of a page without access | pages, guard pages, and the lock while the working set allows it |
| macOS, 64-bit | pages, guard pages, no access at rest (not measured beyond the automatic tests) | pages, guard pages, lock |
| All others, and every 32-bit process | `None` | `None` |

**Who uses it.** `SecretVault`, for its master key:

```csharp
private readonly ProtectedSecret _masterKey; // ProtectedSecret.CreateRandom(16 * 1024, options)

_masterKey.Expose((record, derived), static (masterKey, buffers) => HKDF.Extract(/* ... */)); // open for one SHA-512 pass
```

`Expose` opens the pages, calls the reader and closes them, also after an exception, so no caller can leave them open.
The class has no read in the form of a `using`: a span that is read after the pages closed stops the process with
`AccessViolationException`, which no `catch` sees.

**Options** (`ProtectedSecretOptions`):

| Option | Default | Meaning |
|---|---|---|
| `Required` | `None` | The protections that the caller does not work without. `Create` throws `SecretProtectionException` when one is missing, and the secret is wiped first |
| `NoAccessAtRest` | `true` | `true`: no access between two uses, and each use changes the protection of the pages twice. `false`: the pages stay readable; one use costs some tens of nanoseconds, and a dump holds the secret |

**Limits.**

- It protects a key between two uses, not during one. A cipher that takes the key copies it into a wiped buffer.
- **The lock limit counts pages, and one secret takes one page.** Windows with its default working set locked 44
  secrets; `SetProcessWorkingSetSize` raises that (a minimum of 100 MB locked 20 000). Linux locked the limit
  divided by 4 KB: 16 secrets with the usual limit of 64 KB; `RLIMIT_MEMLOCK` or the capability `CAP_IPC_LOCK`
  raises that. A secret after the limit has no lock, and `Protection` shows it. The vault needs one such region, whatever the number of its secrets.
- Without a lock the page of a secret went to the swap space under memory pressure, also with no access at rest.
- On Windows and macOS a secret is without access at rest (the default) or locked, not both.
- Code that touches the pages outside a use stops the process with `AccessViolationException`, which no `catch`
  sees. That is the purpose of the pages.
- Code in the process, a debugger and a process that may trace this one are not stopped. On Linux such a process
  reads a page without access through `/proc/<pid>/mem`.
- On Linux the two writers of a dump do opposite things: `createdump` of .NET leaves out a page without access and
  does not obey the dump mark, and the kernel obeys the mark and writes a page without access. The default has both.
- One use costs about 0.7 microseconds on Linux and 1.5 on Windows (measured).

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

## The other internal parts

| Type | Role |
|---|---|
| `ProtectedSecretOptions` | The options of `ProtectedSecret`. `SecretVaultOptions.ForTheMasterKey` makes them from the one option of a vault |
| `SecretStore` | The place of one secret: `Bytes`, `Seal`, `Open`, `Close`, `Dispose`, `Protection`. `Allocate` chooses the pages or, where there are none, the array |
| `PageSecretStore` | The store on pages of the system. It holds the order of the calls: lock after the write access, and on Windows and macOS the lock is given back before the pages lose their access |
| `ArraySecretStore` | The store for a platform without such pages: an array of `SecretBytes`, `Protection` is `None` |
| `SecretPages` | A `SafeHandle` over one mapping: it maps, protects, locks, wipes and frees. One of the two files with `unsafe` code: it makes the span over the pages |
| `PageAccess` | `None`, `Read`, `ReadWrite` |
| `UnsafeNativeMethods` | Every call of the operating system that the library makes itself (`VirtualAlloc`, `VirtualProtect`, `VirtualLock`, `mmap`, `mprotect`, `mlock`, `madvise` and their opposites), as `LibraryImport` declarations in one class. The other file with `unsafe` code |
| `SecretReader<TState, TResult>` | The reader that `ProtectedSecret.Expose` calls. The state argument lets a reader be `static`, so it captures nothing |

`unsafe` code is allowed in `SecretPages.cs` and `UnsafeNativeMethods.cs` and in no other file of the library.
`Tests/InteropBoundaryTests.cs` fails for a third file, and a change of one of the two gets an independent review.

## Tests and measurements

| File | What it shows |
|---|---|
| `Tests/SecretMemoryTests.cs` | Each key buffer of the library is in memory that never moves |
| `Tests/SecretWipeTests.cs` | After each operation, also a failed one, every secret buffer that the caller does not get holds zeros |
| `Tests/ProtectedSecretTests.cs` | Behaviour, the reader count, and the state of the pages as the operating system reports it (Windows, Linux) |
| `Tests/ProtectedSecretDumpTests.cs` | Another process writes a full dump of the test process; the dump does not hold a secret at rest |
| `Tests/SecretVaultTests.cs` | Behaviour of the vault, the record against HKDF and AES-GCM computed by other calls, every damaged bit of a record, 20 000 secrets in one vault |
| `Tests/SecretVaultDumpTests.cs` | A full dump holds the records, and neither a sealed secret nor the master key |
| `Tests/SecretVaultOptionsTests.cs` | A vault keeps its master key out of a dump or refuses the system; what each value of `Required` makes of the pages |
| `Tests/PrimitivesPublicApiTests.cs` | The list of everything that a user of the package sees in this namespace, member by member. A new public member fails here |
| `Tests/InteropBoundaryTests.cs` | `unsafe` code and system calls are in two files only |
| `Tests/ProtectedSecretThreadTests.cs` | Several threads in every way to read at one time, `Dispose` from several threads, `Dispose` during reads of the real pages, secrets that several threads make at one time |
| `Tests/SecretVaultThreadTests.cs` | Several threads that seal and read at one time, `Dispose` of the vault during seals, the end of one secret beside the readers of the others |
| `Tests/SecretBufferThreadTests.cs` | Each thread gets buffers of its own from `SafeByteArray.Create` and `SecretBytes`; they never move, and a wipe touches one buffer only |
| `Tests/SecretAccessTests.cs` | The copy of a sealed secret is wiped when its read ends; each read has a copy of its own, so a second `Dispose` changes no other read; the `Dispose` of a copy of the value ends the read; a disposed secret, a disposed vault and a damaged record are refused |
| `Tests/Analyzers/PrimitivesAnalyzersTests.cs` | The compiler rules `HMD007` to `HMD011` report the wrong shapes of these types and stay silent on the correct ones |

## Compiler rules

The build of the library stops for these shapes (`Sources/Analyzers`, with the limits of each rule in its
`README.md`). The rules read the code of the library only; a user of the package does not get them, so the table
is also a list of what to look for in a review of code that uses these types.

| Rule | Shape | What happens without the rule |
|---|---|---|
| `HMD006` | `var key = new byte[32];` for a value that is a secret by its name | the garbage collector moves the array, and a wipe clears one copy of two |
| `HMD007` | `var key = SafeByteArray.Create(32);` or `var access = secret.Open();` without `using` | an exception before `Dispose` leaves the key in memory |
| `HMD008` | a `SafeByteArray` in a field or in a public signature | a copy of the struct is read after another copy was wiped: a key of zeros |
| `HMD009` | `new SafeByteArray(new byte[32])`, `secret.Fill(new byte[n])` | as `HMD006`, under a neutral name |
| `HMD010` | `using var key = ...; return key;`, `return access.Span;` and `return WorkAsync(key);` without `await` | the caller or the task works with zeros |
| `HMD011` | `access.Span.ToArray()`, `masterKey.Expose(0, static (bytes, _) => bytes.ToArray())` | the key is in an ordinary array, or in a `string`, that no code wipes |

The measurements behind the numbers of this file, with their dates, and what was not measured (macOS beyond the
automatic tests, a real Arm64 machine, a hibernation file, a page size other than 4 KB) are in
`docs/protected-secret-plan.md`.
