using DevOnBike.Heimdall.Analyzers;
using Microsoft.CodeAnalysis.Diagnostics;

namespace DevOnBike.Security.Tests.Analyzers
{
    /// <summary>
    /// The rules of <c>Sources/Analyzers</c> about the types of <c>Sources/Main/Primitives</c> (HMD007 - HMD011)
    /// against small snippets: each rule must report the wrong shape, and must stay silent on the correct shape that
    /// looks like it.
    ///
    /// <para>The snippets are compiled against the built library, not against copies of its types. A rule finds
    /// <c>SafeByteArray</c>, <c>SafeByteSpan</c>, <c>ProtectedSecret</c> and <c>SecretAccess</c> by their full
    /// names, so a rule is silent after a change of such a name; the rows that must report then fail here.</para>
    /// </summary>
    public sealed class PrimitivesAnalyzersTests
    {
        private const string Prelude = @"
using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Text;
using System.Threading.Tasks;
using DevOnBike.Heimdall.Primitives;
using Microsoft.AspNetCore.DataProtection;

public class Holder { public byte[] Key { get; set; } }
";

        [Theory]
        [InlineData("var key = SafeByteArray.Create(32); key.Span.Clear();")]
        [InlineData("var key = new SafeByteArray(data); key.Span.Clear();")]
        [InlineData("var key = new SafeByteSpan(stackalloc byte[32]); key.Buffer.Clear();")]
        [InlineData("Use(SafeByteArray.Create(32));")]
        [InlineData("SafeByteArray key; key = SafeByteArray.Create(32); key.Dispose();")]
        [InlineData("var length = SafeByteArray.Create(32).Length;")]
        // a buffer that a method of this compilation made is the caller's to wipe
        [InlineData("var key = Make(); Use(key);")]
        // reported by the rule as it is written: the correct shape is 'using'
        [InlineData("var key = SafeByteArray.Create(32); try { Use(key); } finally { key.Dispose(); }")]
        // an open read of a secret is ended by a using, as a buffer is wiped by one
        [InlineData("var access = sealedSecret.Open(); Use(access.Span.ToArray());")]
        [InlineData("var length = sealedSecret.Open().Length;")]
        public async Task BufferWithoutUsing_Should_Report_WhenNoUsingHoldsTheBuffer(string statement)
        {
            // Act
            var ids = await RunAsync(new SecretBufferWithoutUsingAnalyzer(), Body(statement));

            // Assert
            Assert.Equal(["HMD007"], ids);
        }

        [Theory]
        [InlineData("using var key = SafeByteArray.Create(32); Use(key);")]
        [InlineData("using (var key = SafeByteArray.Create(32)) { Use(key); }")]
        [InlineData("using (SafeByteArray.Create(32)) { }")]
        [InlineData("using var key = new SafeByteSpan(stackalloc byte[32]); key.Buffer.Clear();")]
        [InlineData("using var key = flag ? SafeByteArray.Create(16) : SafeByteArray.Create(32);")]
        [InlineData("using var key = n switch { 16 => SafeByteArray.Create(16), _ => SafeByteArray.Create(32) };")]
        [InlineData("using var key = Make(); Use(key);")]
        [InlineData("var other = Pinned(32); Use(other);")]
        // new(...) with the type on the left: the compiler puts a conversion around it
        [InlineData("using SafeByteArray key = new(Pinned(32)); Use(key);")]
        [InlineData("using (SafeByteArray key = new(Pinned(32))) { Use(key); }")]
        [InlineData("using SafeByteSpan key = new(stackalloc byte[32]); key.Buffer.Clear();")]
        [InlineData("using var access = sealedSecret.Open(); Use(SHA256.HashData(access.Span));")]
        [InlineData("using (var access = sealedSecret.Open()) { Use(SHA256.HashData(access.Span)); }")]
        public async Task BufferWithoutUsing_Should_ReportNothing_WhenAUsingHoldsTheBuffer(string statement)
        {
            // Act
            var ids = await RunAsync(new SecretBufferWithoutUsingAnalyzer(), Body(statement));

            // Assert
            Assert.Empty(ids);
        }

        [Theory]
        [InlineData("private SafeByteArray Derive() { return SafeByteArray.Create(32); }")]
        [InlineData("private SafeByteArray Derive() => SafeByteArray.Create(32);")]
        [InlineData("private SafeByteArray Derive() { return new SafeByteArray(Pinned(32)); }")]
        // the shape of AbstractStreamingAesGcm.DeriveSubKey: made, filled, wiped on a failure, returned
        [InlineData("private SafeByteArray Derive() { var key = SafeByteArray.Create(32); try { key.Span.Fill(1); } catch { key.Dispose(); throw; } return key; }")]
        [InlineData("private SafeByteArray Derive() { var key = SafeByteArray.Create(32); return (key); }")]
        [InlineData("private SafeByteArray Derive() { return new(Pinned(32)); }")]
        [InlineData("private SafeByteArray Derive() => new(Pinned(32));")]
        // one of two locals, by a condition
        [InlineData("private SafeByteArray Pick(bool first) { var a = SafeByteArray.Create(16); var b = SafeByteArray.Create(32); return first ? a : b; }")]
        [InlineData("private async Task<SafeByteArray> DeriveAsync() { await Task.Yield(); return SafeByteArray.Create(32); } public async Task RunAsync() { using var key = await DeriveAsync(); Use(key); }")]
        public async Task BufferWithoutUsing_Should_ReportNothing_WhenTheMethodGivesTheBufferToItsCaller(string member)
        {
            // Act
            var ids = await RunAsync(new SecretBufferWithoutUsingAnalyzer(), Members(member));

            // Assert
            Assert.Empty(ids);
        }

        [Theory]
        // the array leaves without its wrapper: nobody can dispose it
        [InlineData("private byte[] Derive() { var key = SafeByteArray.Create(32); return key; }")]
        // the lambda returns the local, the method does not
        [InlineData("private void Derive() { var key = SafeByteArray.Create(32); Func<SafeByteArray> get = () => key; using var again = get(); }")]
        [InlineData("private SafeByteArray _held = SafeByteArray.Create(32);")]
        // a buffer behind an await, and one that a property makes
        [InlineData("private async Task<SafeByteArray> DeriveAsync() { await Task.Yield(); return SafeByteArray.Create(32); } public async Task RunAsync() { var key = await DeriveAsync(); Use(key); }")]
        [InlineData("private SafeByteArray Fresh => SafeByteArray.Create(32); public void M() { var key = Fresh; Use(key); }")]
        public async Task BufferWithoutUsing_Should_Report_WhenTheMethodDoesNotReturnTheBufferItself(string member)
        {
            // Act
            var ids = await RunAsync(new SecretBufferWithoutUsingAnalyzer(), Members(member));

            // Assert
            Assert.Equal(["HMD007"], ids);
        }

        [Theory]
        [InlineData("private SafeByteArray _key;")]
        [InlineData("private static SafeByteArray Shared;")]
        [InlineData("private readonly SafeByteArray[] _keys;")]
        [InlineData("private List<SafeByteArray> _keys;")]
        [InlineData("private (SafeByteArray Key, int Id) _pair;")]
        [InlineData("private SafeByteArray? _maybe;")]
        [InlineData("private SafeByteArray Key { get; set; }")]
        [InlineData("public SafeByteArray Key => default;")]
        [InlineData("public void Take(SafeByteArray key) { }")]
        [InlineData("protected void Take(int id, SafeByteArray key) { }")]
        [InlineData("public SafeByteArray Derive() { return SafeByteArray.Create(32); }")]
        [InlineData("public C(SafeByteArray key) { }")]
        [InlineData("public interface ITaker { void Take(SafeByteArray key); }")]
        // a parameter of a primary constructor that a member reads is a field of the object, whoever sees the type
        [InlineData("internal sealed class K(SafeByteArray key) { public int M() => key.Length; }")]
        public async Task BufferInMember_Should_Report_WhenTheStructOutlivesOneMethod(string member)
        {
            // Act
            var ids = await RunAsync(new SecretBufferInMemberAnalyzer(), Members(member));

            // Assert
            Assert.Equal(["HMD008"], ids);
        }

        [Theory]
        [InlineData("private SafeByteArray Derive() { return SafeByteArray.Create(32); }")]
        [InlineData("internal void Take(SafeByteArray key) { }")]
        [InlineData("private SafeByteArray Fresh => SafeByteArray.Create(32);")]
        [InlineData("private ProtectedSecret _key;")]
        [InlineData("private byte[] _key;")]
        [InlineData("public void Take(ISecret key) { }")]
        [InlineData("public void Take(ReadOnlySpan<byte> key) { using var copy = SafeByteArray.Create(key.Length); key.CopyTo(copy); }")]
        // public in a type that no other assembly sees
        [InlineData("internal class Inner { public void Take(SafeByteArray key) { } }")]
        public async Task BufferInMember_Should_ReportNothing_WhenTheStructStaysInsideTheAssemblyAndOutOfFields(string member)
        {
            // Act
            var ids = await RunAsync(new SecretBufferInMemberAnalyzer(), Members(member));

            // Assert
            Assert.Empty(ids);
        }

        [Theory]
        [InlineData("using var key = new SafeByteArray(new byte[32]);")]
        [InlineData("using var key = new SafeByteArray(data.AsSpan().ToArray());")]
        [InlineData("using var key = new SafeByteArray(GC.AllocateArray<byte>(32));")]
        [InlineData("using var key = new SafeByteSpan(new byte[32]);")]
        [InlineData("using var key = new SafeByteSpan(new byte[32].AsSpan());")]
        [InlineData("using var key = new SafeByteSpan(new Span<byte>(new byte[32]));")]
        [InlineData("var plain = new byte[32]; using var key = new SafeByteArray(plain);")]
        [InlineData("var plain = new byte[secret.Length]; secret.Fill(plain);")]
        [InlineData("SecretExtensions.Fill(secret, new byte[n]);")]
        [InlineData("secret.WriteSecretIntoBuffer(new ArraySegment<byte>(new byte[n]));")]
        [InlineData("var plain = new byte[n]; secret.WriteSecretIntoBuffer(new ArraySegment<byte>(plain, 0, n));")]
        // through the classes of the library, and through the conversion of an array to a segment
        [InlineData("var plain = GC.AllocateArray<byte>(n); held.WriteSecretIntoBuffer(new ArraySegment<byte>(plain));")]
        [InlineData("var plain = new byte[n]; sealedSecret.WriteSecretIntoBuffer(plain);")]
        // the array is the first parameter, wherever the call names it
        [InlineData("secret.WriteSecretIntoBuffer(new ArraySegment<byte>(count: n, offset: 0, array: new byte[n]));")]
        [InlineData("using var key = new SafeByteSpan(MemoryExtensions.AsSpan(start: 0, array: new byte[32]));")]
        public async Task SecretDestination_Should_Report_WhenASecretGoesIntoANewOrdinaryArray(string statement)
        {
            // Act
            var ids = await RunAsync(new SecretDestinationAnalyzer(), Body(statement));

            // Assert
            Assert.Equal(["HMD009"], ids);
        }

        [Theory]
        [InlineData("using var key = SafeByteArray.Create(32); secret.Fill(key);")]
        [InlineData("using var key = SafeByteArray.Create(32); secret.WriteSecretIntoBuffer(new ArraySegment<byte>(key));")]
        [InlineData("using var key = new SafeByteArray(Pinned(32));")]
        [InlineData("using var key = new SafeByteArray(GC.AllocateArray<byte>(32, pinned: true));")]
        [InlineData("using var key = new SafeByteSpan(stackalloc byte[32]);")]
        [InlineData("var plain = Pinned(n); secret.Fill(plain);")]
        // an array that the method did not make: the rule cannot know where it is
        [InlineData("using var key = new SafeByteArray(data);")]
        [InlineData("secret.Fill(data);")]
        // a new ordinary array that no secret goes into
        [InlineData("var other = new byte[n]; Use(other);")]
        [InlineData("var segment = new ArraySegment<byte>(new byte[n]);")]
        public async Task SecretDestination_Should_ReportNothing_WhenTheArrayNeverMovesOrIsNotKnown(string statement)
        {
            // Act
            var ids = await RunAsync(new SecretDestinationAnalyzer(), Body(statement));

            // Assert
            Assert.Empty(ids);
        }

        [Theory]
        [InlineData("public byte[] Derive() { using var key = SafeByteArray.Create(32); return key; }")]
        [InlineData("public byte[] Derive() { using (var key = SafeByteArray.Create(32)) { return key; } }")]
        [InlineData("public SafeByteArray Derive() { using var key = SafeByteArray.Create(32); return key; }")]
        [InlineData("public Span<byte> Derive() { using var key = SafeByteArray.Create(32); return key.Span; }")]
        [InlineData("public ReadOnlySpan<byte> Derive() { using var key = SafeByteArray.Create(32); return key; }")]
        [InlineData("public void Store() { using var key = SafeByteArray.Create(32); _raw = key; }")]
        [InlineData("public void Store(Holder holder) { using var key = SafeByteArray.Create(32); holder.Key = key; }")]
        [InlineData("public Holder Store() { using var key = SafeByteArray.Create(32); return new Holder { Key = key }; }")]
        [InlineData("public void Store(out byte[] result) { using var key = SafeByteArray.Create(32); result = key; }")]
        // the task can still run when the using wipes the buffer
        [InlineData("public Task Work() { using var key = SafeByteArray.Create(32); return WorkAsync(key); }")]
        [InlineData("public ValueTask<int> Work() { using var key = SafeByteArray.Create(32); return CountAsync(key); }")]
        [InlineData("public Task Work() { using var key = SafeByteArray.Create(32); return WorkAsync(key).ContinueWith(_ => { }); }")]
        // the other ways out of the method
        [InlineData("public void Store() { using var key = SafeByteArray.Create(32); _raw ??= key; }")]
        [InlineData("public byte[] Derive(bool ok) { using var key = SafeByteArray.Create(32); return ok ? key : null; }")]
        [InlineData("public byte[] Derive(int m) { using var key = SafeByteArray.Create(32); return m switch { 1 => key, _ => null }; }")]
        [InlineData("public (byte[] Key, int Id) Derive() { using var key = SafeByteArray.Create(32); return (key, 1); }")]
        [InlineData("private byte[][] _keys = new byte[2][]; public void Store() { using var key = SafeByteArray.Create(32); _keys[0] = key; }")]
        [InlineData("private Dictionary<int, byte[]> _cache = new(); public void Store() { using var key = SafeByteArray.Create(32); _cache[1] = key; }")]
        [InlineData("public Task Work() { using var key = SafeByteArray.Create(32); return Task.WhenAll(WorkAsync(key), WorkAsync(key)); }")]
        [InlineData("public void Fill(ref byte[] target) { using var key = SafeByteArray.Create(32); target = key; }")]
        [InlineData("public ReadOnlySpan<byte> Derive() { using var key = SafeByteArray.Create(32); return key.ReadOnlySpan; }")]
        [InlineData("public Span<byte> Derive(Span<byte> stack) { using var key = new SafeByteSpan(stack); return key.Buffer; }")]
        // the span of an open read is valid until the using ends the read
        [InlineData("internal ReadOnlySpan<byte> Read(SealedSecret held) { using var access = held.Open(); return access.Span; }")]
        // the value goes out through a second local, through a part of the span, or through a copy of the struct
        [InlineData("internal ReadOnlySpan<byte> Read(SealedSecret held) { using var access = held.Open(); var span = access.Span; return span; }")]
        [InlineData("internal ReadOnlySpan<byte> Read(SealedSecret held) { using var access = held.Open(); return access.Span.Slice(0, 16); }")]
        [InlineData("internal ReadOnlySpan<byte> Read(SealedSecret held) { using var access = held.Open(); return access.Span[..16]; }")]
        [InlineData("internal ReadOnlySpan<byte> Read(SealedSecret held) { using var access = held.Open(); var copy = access; return copy.Span; }")]
        [InlineData("internal SecretAccess Read(SealedSecret held) { using var access = held.Open(); return access; }")]
        [InlineData("public byte[] Derive() { using var key = SafeByteArray.Create(32); byte[] raw = key; return raw; }")]
        [InlineData("public Span<byte> Derive() { using var key = SafeByteArray.Create(32); var part = key.Span.Slice(0, 16); return part; }")]
        // a local with a wider scope than the using still has the span when the using ends
        [InlineData("internal void Run(SealedSecret held) { ReadOnlySpan<byte> key; using (var access = held.Open()) { key = access.Span; } Use(key.ToArray()); }")]
        [InlineData("internal void Run(SealedSecret held) { ReadOnlySpan<byte> key; { using var access = held.Open(); key = access.Span; } Use(key.ToArray()); }")]
        [InlineData("internal void Fill(SealedSecret held, ref ReadOnlySpan<byte> target) { using var access = held.Open(); target = access.Span; }")]
        [InlineData("internal void Fill(SealedSecret held, out ReadOnlySpan<byte> target) { using var access = held.Open(); target = access.Span; }")]
        public async Task WipedBuffer_Should_Report_WhenTheBufferOfAUsingLeavesItsMethod(string member)
        {
            // Act
            var ids = await RunAsync(new WipedBufferLeavesMethodAnalyzer(), Members(member));

            // Assert
            Assert.Equal(["HMD010"], ids);
        }

        [Theory]
        [InlineData("public void Run() { using var key = SafeByteArray.Create(32); Use(key); }")]
        [InlineData("public int Derive() { using var key = SafeByteArray.Create(32); return key.Length; }")]
        // a copy is another array; HMD006 reads its name
        [InlineData("public byte[] Derive() { using var key = SafeByteArray.Create(32); return key.Span.ToArray(); }")]
        [InlineData("public byte[] Derive() { using var key = SafeByteArray.Create(32); return SHA256.HashData(key.ReadOnlySpan); }")]
        [InlineData("public async Task Work() { using var key = SafeByteArray.Create(32); await WorkAsync(key); }")]
        [InlineData("public Task Work() { using var key = SafeByteArray.Create(32); Use(key); return Task.CompletedTask; }")]
        [InlineData("public Task Work() { var other = new byte[1]; return WorkAsync(other); }")]
        // no using: the caller holds the buffer
        [InlineData("private SafeByteArray Derive() { var key = SafeByteArray.Create(32); return key; }")]
        // the setter of the platform copies the key
        [InlineData("public void Run() { using var key = SafeByteArray.Create(32); using var aes = Aes.Create(); aes.Key = key; }")]
        // the lambda returns to its caller inside the method, while the buffer is not yet wiped
        [InlineData("public void Run() { using var key = SafeByteArray.Create(32); Func<byte[]> get = () => key; Use(get()); }")]
        [InlineData("public void Run() { byte[] seen = null; using var key = SafeByteArray.Create(32); seen = key; Use(seen); }")]
        // an object that is a local of this method, or that an initializer makes here, is not followed
        [InlineData("public void Run() { using var key = SafeByteArray.Create(32); var holder = new Holder { Key = key }; Use(holder.Key); }")]
        [InlineData("public void Run() { using var key = SafeByteArray.Create(32); var holder = new Holder(); holder.Key = key; Use(holder.Key); }")]
        [InlineData("public void Run() { using var key = SafeByteArray.Create(32); (byte[] Key, int Id) pair = default; pair.Key = key; Use(pair.Key); }")]
        [InlineData("public void Run() { using var key = SafeByteArray.Create(32); var local = new byte[1][]; local[0] = key; Use(local[0]); }")]
        [InlineData("internal byte[] Tag(SealedSecret held, byte[] message) { using var access = held.Open(); return HMACSHA256.HashData(access.Span, message); }")]
        [InlineData("internal int Size(SealedSecret held) { using var access = held.Open(); return access.Length; }")]
        // a second local in the scope of the using ends with it
        [InlineData("internal int Run(SealedSecret held) { using var access = held.Open(); var span = access.Span; var part = span.Slice(0, 4); return part.Length + SHA256.HashData(span).Length; }")]
        [InlineData("internal void Run(SealedSecret held) { using (var access = held.Open()) { ReadOnlySpan<byte> key; key = access.Span; Use(SHA256.HashData(key)); } }")]
        [InlineData("internal void Run(SealedSecret held) { ReadOnlySpan<byte> key; using var access = held.Open(); key = access.Span; Use(SHA256.HashData(key)); }")]
        [InlineData("public byte[] Run() { using var key = SafeByteArray.Create(32); var other = key.Span.ToArray(); return other; }")]
        public async Task WipedBuffer_Should_ReportNothing_WhenTheBufferStaysInItsMethod(string member)
        {
            // Act
            var ids = await RunAsync(new WipedBufferLeavesMethodAnalyzer(), Members(member));

            // Assert
            Assert.Empty(ids);
        }

        [Theory]
        [InlineData("var copy = held.Expose(0, static (bytes, _) => bytes.ToArray());")]
        [InlineData("var copy = held.Expose(0, static (bytes, _) => bytes.Slice(0, 16).ToArray());")]
        [InlineData("var copy = held.Expose(0, static (bytes, _) => bytes[..16].ToArray());")]
        [InlineData("var copy = held.Expose(0, static (bytes, _) => { var part = bytes.Slice(0, 16); return part.ToArray(); });")]
        [InlineData("var copy = held.Expose(0, delegate(ReadOnlySpan<byte> bytes, int state) { return bytes.ToArray(); });")]
        [InlineData("byte[] copy = null; held.Expose(0, (bytes, _) => { copy = bytes.ToArray(); return 0; });")]
        [InlineData("var text = held.Expose(0, static (bytes, _) => Convert.ToBase64String(bytes));")]
        [InlineData("var text = held.Expose(0, static (bytes, _) => Convert.ToHexString(bytes[..4]));")]
        [InlineData("var text = held.Expose(0, static (bytes, _) => Encoding.UTF8.GetString(bytes));")]
        [InlineData("var text = held.Expose(Encoding.ASCII, static (bytes, encoding) => encoding.GetString(bytes));")]
        [InlineData("var text = held.Expose(0, static (bytes, _) => Convert.ToHexStringLower(bytes));")]
        // BitConverter.ToString takes an array, so the copy that is reported is the ToArray() before it
        [InlineData("var text = held.Expose(0, static (bytes, _) => BitConverter.ToString(bytes.ToArray()));")]
        // the same copies from the span of an open read
        [InlineData("using var access = sealedSecret.Open(); var copy = access.Span.ToArray();")]
        [InlineData("using var access = sealedSecret.Open(); var text = Convert.ToHexString(access.Span);")]
        [InlineData("using var access = sealedSecret.Open(); var part = access.Span[..16]; var text = Encoding.UTF8.GetString(part);")]
        [InlineData("using var access = sealedSecret.Open(); var copy = access.Span.Slice(0, 4).ToArray();")]
        // every method of the platform that makes a string of the span
        [InlineData("using var access = sealedSecret.Open(); var text = System.Buffers.Text.Base64Url.EncodeToString(access.Span);")]
        [InlineData("using var access = sealedSecret.Open(); var pem = PemEncoding.WriteString(\"PRIVATE KEY\", access.Span);")]
        [InlineData("var pem = held.Expose(0, static (bytes, _) => PemEncoding.WriteString(\"PRIVATE KEY\", bytes));")]
        public async Task SecretCopyInReader_Should_Report_WhenTheReaderCopiesTheSecret(string statement)
        {
            // Act
            var ids = await RunAsync(new SecretCopyInReaderAnalyzer(), Body(statement));

            // Assert
            Assert.Equal(["HMD011"], ids);
        }

        [Theory]
        // a result that is computed from the secret is not a copy of it
        [InlineData("var tag = held.Expose(data, static (key, message) => HMACSHA256.HashData(key, message));")]
        [InlineData("var length = held.Expose(0, static (bytes, _) => bytes.Length);")]
        // the correct way out: into a buffer that the state carries and that a using wipes
        [InlineData("using var buffer = SafeByteArray.Create(held.Length); held.Expose((byte[])buffer, static (bytes, target) => { bytes.CopyTo(target); return 0; });")]
        // the state is not the secret
        [InlineData("var copy = held.Expose(data, static (bytes, other) => other.AsSpan().ToArray());")]
        [InlineData("var text = held.Expose(data, static (bytes, other) => Convert.ToHexString(other));")]
        // a method group is not read: a limit of the rule
        [InlineData("var copy = held.Expose(0, Read);")]
        // not a reader of Expose
        [InlineData("var copy = data.AsSpan().ToArray(); var text = Convert.ToHexString(data);")]
        // a result that is computed from the span of an open read is no copy
        [InlineData("using var access = sealedSecret.Open(); var tag = HMACSHA256.HashData(access.Span, data);")]
        [InlineData("using var access = sealedSecret.Open(); using var buffer = SafeByteArray.Create(access.Length); access.Span.CopyTo(buffer.Span);")]
        [InlineData("using var access = sealedSecret.Open(); var length = access.Length; var other = data.AsSpan().ToArray();")]
        // a string that is not made of the span, and a method of this compilation, whose body the rule does not read
        [InlineData("var text = held.Expose(0, static (bytes, _) => bytes.Length.ToString());")]
        [InlineData("string Describe(ReadOnlySpan<byte> bytes) => bytes.Length.ToString(); var text = held.Expose(0, (bytes, _) => Describe(bytes));")]
        public async Task SecretCopyInReader_Should_ReportNothing_WhenTheReaderMakesNoCopy(string statement)
        {
            // Act
            var ids = await RunAsync(new SecretCopyInReaderAnalyzer(), Body(statement));

            // Assert
            Assert.Empty(ids);
        }

        [Fact]
        public async Task TheMessages_Should_NameTheOpenRead_AndNotABuffer()
        {
            // Act
            var withoutUsing = await MessagesAsync(new SecretBufferWithoutUsingAnalyzer(), Body("var access = sealedSecret.Open(); Use(SHA256.HashData(access.Span));"));
            var leaves = await MessagesAsync(new WipedBufferLeavesMethodAnalyzer(), Members("private ReadOnlySpan<byte> Read(SealedSecret held) { using var access = held.Open(); return access.Span; }"));
            var stored = await MessagesAsync(new WipedBufferLeavesMethodAnalyzer(), Members("internal void Read(SealedSecret held, ref ReadOnlySpan<byte> target) { using var access = held.Open(); target = access.Span; }"));
            var copy = await MessagesAsync(new SecretCopyInReaderAnalyzer(), Body("using var access = sealedSecret.Open(); Use(access.Span.ToArray());"));

            // Assert
            Assert.Equal(
                "'access' is not in a 'using', so no path is sure to end the read, and the secret stays open; write 'using var', or return it to a caller that does",
                Assert.Single(withoutUsing));
            Assert.Equal(
                "The 'using' of 'access' ends the read when this method ends, and the caller gets a span of zeros; compute the result in this method",
                Assert.Single(leaves));
            Assert.Equal(
                "The 'using' of 'access' ends the read when this method ends, and 'target' then holds a span of zeros; keep the SealedSecret, not its open read",
                Assert.Single(stored));
            Assert.Equal(
                "This code copies the secret with 'ToArray()', and no code wipes that copy; compute the result from the span of the open read, or copy into a buffer of SafeByteArray.Create",
                Assert.Single(copy));
        }

        [Fact]
        public async Task TheMessages_Should_NameTheValueAndTheCorrectShape()
        {
            // Act
            var withoutUsing = await MessagesAsync(new SecretBufferWithoutUsingAnalyzer(), Body("var subKey = SafeByteArray.Create(32); Use(SafeByteArray.Create(16));"));
            var inMember = await MessagesAsync(new SecretBufferInMemberAnalyzer(), Members("private SafeByteArray _key; public C(SafeByteArray key) { } public SafeByteArray Derive() { return default; }"));
            var destination = await MessagesAsync(new SecretDestinationAnalyzer(), Body("var plain = data.AsSpan().ToArray(); secret.Fill(plain);"));
            var leaves = await MessagesAsync(new WipedBufferLeavesMethodAnalyzer(), Members("public byte[] Derive() { using var subKey = SafeByteArray.Create(32); _raw = subKey; return subKey; } public Task Work() { using var subKey = SafeByteArray.Create(32); return WorkAsync(subKey); }"));
            var copy = await MessagesAsync(new SecretCopyInReaderAnalyzer(), Body("held.Expose(0, static (bytes, _) => Convert.ToHexString(bytes));"));

            // Assert
            Assert.Equal(2, withoutUsing.Count);
            Assert.StartsWith("'subKey' is not in a 'using'", withoutUsing[0]);
            Assert.StartsWith("The new SafeByteArray is not in a 'using'", withoutUsing[1]);

            Assert.Equal(3, inMember.Count);
            Assert.StartsWith("The field '_key' is a SafeByteArray", inMember[0]);
            Assert.StartsWith("The parameter 'key' of 'C' is a SafeByteArray", inMember[1]);
            Assert.StartsWith("The return value of 'Derive' is a SafeByteArray", inMember[2]);

            Assert.StartsWith("'Fill()' takes a secret, and 'Span.ToArray()' made its array where the garbage collector can move it", Assert.Single(destination));

            Assert.Equal(3, leaves.Count);
            Assert.StartsWith("The 'using' of 'subKey' wipes the buffer when this method ends, and '_raw' then holds zeros", leaves[0]);
            Assert.StartsWith("The 'using' of 'subKey' wipes the buffer when this method ends, and the caller gets zeros", leaves[1]);
            Assert.StartsWith("The 'using' of 'subKey' wipes the buffer when this method ends, and the task that this method returns can still run then", leaves[2]);

            Assert.StartsWith("The reader of Expose copies the secret with 'Convert.ToHexString()'", Assert.Single(copy));
        }

        [Theory]
        [InlineData("Other.Place", 0)]
        // the control: the same text under the names that the rules look for is reported by each of the five
        [InlineData("DevOnBike.Heimdall.Primitives", 5)]
        public async Task EveryRule_Should_FindTheTypesByTheirFullNames(string @namespace, int rulesThatReport)
        {
            // Arrange: one wrong shape for each rule, over types that this text declares itself
            var source = @"
using System;
namespace " + @namespace + @"
{
    public delegate TResult SecretReader<in TState, out TResult>(ReadOnlySpan<byte> secret, TState state);
    public struct SafeByteArray : IDisposable
    {
        public SafeByteArray(byte[] bytes) { }
        public static SafeByteArray Create(int length) { return default; }
        public static implicit operator byte[](SafeByteArray value) { return null; }
        public void Dispose() { }
    }
    public sealed class ProtectedSecret
    {
        public TResult Expose<TState, TResult>(TState state, SecretReader<TState, TResult> reader) { return default; }
    }
    public class C
    {
        private SafeByteArray _key;                                                    // HMD008
        private byte[] _raw;
        public void Lost() { var key = SafeByteArray.Create(32); }                     // HMD007
        public void Moves() { using var key = new SafeByteArray(new byte[32]); }       // HMD009
        public void Leaves() { using var key = SafeByteArray.Create(32); _raw = key; } // HMD010
        public byte[] Copies(ProtectedSecret held) { return held.Expose(0, static (bytes, _) => bytes.ToArray()); } // HMD011
    }
}";

            DiagnosticAnalyzer[] analyzers =
            [
                new SecretBufferWithoutUsingAnalyzer(),
                new SecretBufferInMemberAnalyzer(),
                new SecretDestinationAnalyzer(),
                new WipedBufferLeavesMethodAnalyzer(),
                new SecretCopyInReaderAnalyzer()
            ];

            // Act
            var reporting = 0;

            foreach (var analyzer in analyzers)
            {
                reporting += (await AnalyzerHarness.RunAsync(analyzer, source)).Count > 0 ? 1 : 0;
            }

            // Assert
            Assert.Equal(rulesThatReport, reporting);
        }

        private static string Body(string statement)
        {
            return Members(@"
    internal void Run(ISecret secret, ProtectedSecret held, SealedSecret sealedSecret, byte[] data, bool flag, int n)
    {
        " + statement + @"
    }");
        }

        private static string Members(string member)
        {
            return Prelude + @"
public class C
{
    private byte[] _raw;
    private static byte[] Pinned(int n) { return GC.AllocateArray<byte>(n, pinned: true); }
    private static SafeByteArray Make() { return SafeByteArray.Create(32); }
    private static void Use(byte[] bytes) { }
    private static Task WorkAsync(byte[] bytes) { return Task.CompletedTask; }
    private static ValueTask<int> CountAsync(byte[] bytes) { return new ValueTask<int>(bytes.Length); }
    private static byte[] Read(ReadOnlySpan<byte> bytes, int state) { return bytes.ToArray(); }
    private byte[] Raw() { return _raw; }
    " + member + @"
}";
        }

        private static Task<IReadOnlyList<string>> RunAsync(DiagnosticAnalyzer analyzer, string source)
        {
            return AnalyzerHarness.RunAsync(analyzer, source, withLibrary: true);
        }

        private static Task<IReadOnlyList<string>> MessagesAsync(DiagnosticAnalyzer analyzer, string source)
        {
            return AnalyzerHarness.RunMessagesAsync(analyzer, source, withLibrary: true);
        }
    }
}
