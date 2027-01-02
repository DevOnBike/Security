using DevOnBike.Heimdall.Analyzers;

namespace DevOnBike.Security.Tests.Analyzers
{
    /// <summary>
    /// The four rules about <c>IDisposable</c>: HMD019 (an object that nobody disposes), HMD020 (an object that is in use
    /// after its <c>using</c>), HMD021 (a type that does not dispose what it makes) and HMD022 (a method that disposes an
    /// object of its caller).
    /// </summary>
    public sealed class DisposableAnalyzersTests
    {
        private const string Prelude = @"
using System;
using System.Collections.Generic;
using System.Formats.Asn1;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
public class Key : IDisposable, IAsyncDisposable
{
    public int Size { get; set; }
    public static Key Create() => new Key();
    public static Task<Key> CreateAsync() => Task.FromResult(new Key());
    public static Key Of(Key other) => other;
    public Key Clone() => new Key();
    public byte[] Sign(byte[] data) => data;
    public Task<byte[]> SignAsync(byte[] data) => Task.FromResult(data);
    public void Dispose() { }
    public ValueTask DisposeAsync() => default;
}
public class Holder : IDisposable { public Holder(Key key) { } public Holder() { } public Key Key { get; set; } public void Dispose() { } }
public class Plain { public Plain(Key key) { } }
public class Result { public Key Key { get; set; } public bool Valid { get; set; } }
public class Work
{
    public static void Use(Key key) { }
    public static byte[] Hash(Key key) => null;
    public static Task UseAsync(Key key) => Task.CompletedTask;
    public static void Check() { }
}
";

        // --- HMD019 ---

        [Theory]
        // nothing holds it
        [InlineData("void M() { new Key(); }", "nothing holds it")]
        [InlineData("void M() { Key.Create(); }", "nothing holds it")]
        [InlineData("void M() { _ = new Key(); }", "nothing holds it")]
        [InlineData("async Task M() { await Key.CreateAsync(); }", "nothing holds it")]
        [InlineData("byte[] M(byte[] data) => SHA256.Create().ComputeHash(data);", "only 'ComputeHash' uses it")]
        [InlineData("byte[] M(byte[] data) => new Key().Sign(data);", "only 'Sign' uses it")]
        [InlineData("int M() => Key.Create().Size;", "only 'Size' uses it")]
        [InlineData("byte[] M(byte[] data) => Key.Create()?.Sign(data);", "only one expression uses it")]
        [InlineData("void M() { Work.Use(new Key()); }", "'Use' gets it")]
        [InlineData("async Task M() { Work.Use(await Key.CreateAsync().ConfigureAwait(false)); }", "'Use' gets it")]
        [InlineData("static Plain Check(Key key) => null; Plain M() => Check(new Key());", "'Check' gets it")]
        [InlineData("bool M() => Key.Create() != null;", "the comparison does not keep it")]
        [InlineData("bool M() => Key.Create() is null;", "the comparison does not keep it")]
        // a local that no path, or not each path, disposes
        [InlineData("void M() { var key = new Key(); key.Sign(null); }", "Nobody disposes 'key'")]
        [InlineData("void M(bool big) { var key = big ? Key.Create() : null; Work.Use(key); }", "Nobody disposes 'key'")]
        [InlineData("async Task M() { var key = await Key.CreateAsync(); key.Sign(null); }", "Nobody disposes 'key'")]
        [InlineData("void M() { Key key; key = new Key(); Work.Use(key); }", "Nobody disposes 'key'")]
        [InlineData("void M() { if (Key.Create() is { } key) { key.Sign(null); } }", "Nobody disposes 'key'")]
        [InlineData("void M() { if (Key.Create() is Key key) { key.Sign(null); } }", "Nobody disposes 'key'")]
        [InlineData("void M() { var key = new Key(); Work.Use(key); key.Dispose(); }", "'key' is disposed on one path only")]
        [InlineData("void M() { var key = new Key(); Work.Use(key); key?.Dispose(); }", "'key' is disposed on one path only")]
        [InlineData("void M() { var key = new Key(); try { Work.Use(key); } catch { key.Dispose(); throw; } }", "'key' is disposed on one path only")]
        // given away, but a call before it can throw
        [InlineData("Key M() { var key = new Key(); Work.Use(key); return key; }", "'key' is lost when 'Use' throws")]
        [InlineData("Key M() { var key = new Key(); Work.Check(); return key; }", "'key' is lost when 'Check' throws")]
        [InlineData("Holder M() { var key = new Key(); var list = new List<int>(); return new Holder(key); }", "'key' is lost when 'new List' throws")]
        [InlineData("Key M(bool bad) { var key = new Key(); if (bad) { throw null; } return key; }", "'key' is lost when 'throw' throws")]
        [InlineData("async Task<Key> M(Task before) { var key = new Key(); await before; return key; }", "'key' is lost when 'await' throws")]
        [InlineData("private Key _key; void M() { var key = new Key(); Work.Check(); _key = key; }", "'key' is lost when 'Check' throws")]
        // the guard must cover the call
        [InlineData("Key M() { var key = new Key(); try { Work.Use(key); } catch { key.Dispose(); throw; } Work.Check(); return key; }", "'key' is lost when 'Check' throws")]
        // the caller cannot know
        [InlineData("Key Current => new Key();", "The property makes a new 'Key' at each read")]
        [InlineData("Key Current { get { return Key.Create(); } }", "The property makes a new 'Key' at each read")]
        [InlineData("object M() => new Key();", "leaves as 'Object'")]
        [InlineData("IFormattable M() => (IFormattable)(object)Key.Create();", "leaves as 'IFormattable'")]
        public async Task NewDisposable_Should_BeReported_WhenOnePathHasNoOwnerForIt(string member, string expected)
        {
            // Act
            var messages = await AnalyzerHarness.RunMessagesAsync(new DisposableWithoutOwnerAnalyzer(), Prelude + "public class C { " + member + " }");

            // Assert
            Assert.Contains(expected, Assert.Single(messages), StringComparison.Ordinal);
        }

        [Theory]
        [InlineData("void M() { using var key = new Key(); key.Sign(null); }")]
        [InlineData("void M() { using (var key = Key.Create()) { key.Sign(null); } }")]
        [InlineData("void M() { using (Key.Create()) { } }")]
        [InlineData("void M(bool big) { using var key = big ? Key.Create() : null; }")]
        [InlineData("async Task M() { await using var key = await Key.CreateAsync(); }")]
        [InlineData("async Task M() { var key = new Key(); await using (key.ConfigureAwait(false)) { Work.Use(key); } }")]
        [InlineData("void M() { if (Key.Create() is { } key) { using (key) { key.Sign(null); } } }")]
        [InlineData("void M() { var key = new Key(); try { Work.Use(key); } finally { key.Dispose(); } }")]
        [InlineData("void M() { Key key = null; try { key = new Key(); Work.Use(key); } finally { key?.Dispose(); } }")]
        [InlineData("void M() { var key = new Key(); try { Work.Use(key); } catch { key.Dispose(); throw; } key.Dispose(); }")]
        // given away at once, or after work that a catch covers
        [InlineData("Key M() => new Key();")]
        [InlineData("Task<Key> M() => Key.CreateAsync();")]
        [InlineData("async Task<Key> M() => await Key.CreateAsync();")]
        [InlineData("IDisposable M() => new Key();")]
        [InlineData("Key M() { var key = new Key(); return key; }")]
        [InlineData("Key M() { var key = new Key { Size = 1 }; key.Size = 2; return key; }")]
        [InlineData("Key M() { var key = new Key(); try { Work.Use(key); return key; } catch { key.Dispose(); throw; } }")]
        [InlineData("async Task<Key> M() { var key = new Key(); try { Work.Use(key); } catch { await key.DisposeAsync().ConfigureAwait(false); throw; } return key; }")]
        [InlineData("Key M() { var key = new Key(); if (OperatingSystem.IsLinux()) { key.Size = 1; } return key; }")]
        [InlineData("IEnumerable<Key> M() { yield return new Key(); }")]
        [InlineData("(Key, int) M() { var key = new Key(); return (key, 1); }")]
        [InlineData("static void DisposeBoth(Key a, Key b) { } Key M() { var key = new Key(); try { Work.Use(key); return key; } catch { DisposeBoth(key, null); throw; } }")]
        // another owner
        [InlineData("static Result Check(Key key) => new Result { Key = key }; Result M() { var key = new Key(); return Check(key); }")]
        [InlineData("Holder M() => new Holder(new Key());")]
        [InlineData("Plain M() { var key = new Key(); return new Plain(key); }")]
        [InlineData("private Key _key; void M() { _key = new Key(); _key ??= Key.Create(); }")]
        [InlineData("private readonly Key _key = new Key(); public Key Own { get; } = Key.Create(); private static readonly Key All = new Key();")]
        [InlineData("private Key _key; Key Current => _key ??= new Key();")]
        [InlineData("void M(List<Key> keys) { keys.Add(new Key()); var key = new Key(); keys.Add(key); }")]
        [InlineData("Key[] M() { var key = new Key(); return new[] { key, new Key() }; }")]
        [InlineData("List<Key> M() => [new Key()];")]
        [InlineData("Key M() => Key.Of(new Key());")]
        [InlineData("static IDisposable Wrap(Key key) => key; IDisposable M() => Wrap(new Key());")]
        [InlineData("static Task<IDisposable> WrapAsync(Key key) => null; Task<IDisposable> M() => WrapAsync(new Key());")]
        [InlineData("static C Create(Key key) => null; C M() => Create(new Key());")]
        [InlineData("void M(Holder holder) { holder.Key = new Key(); }")]
        [InlineData("void M(out Key key) { key = new Key(); }")]
        [InlineData("Action M() { var key = new Key(); return () => key.Dispose(); }")]
        // the object was there before, and a property keeps what it gives
        [InlineData("void M(List<Key> keys) { keys.First().Sign(null); var last = keys.Last(); last.Sign(null); }")]
        [InlineData("void M(Stack<Key> keys, Holder holder) { var key = keys.Pop(); key.Sign(null); var own = holder.Key; own.Sign(null); }")]
        [InlineData("void M(Key key) { key.Clone().Dispose(); }")]
        // nothing to release
        [InlineData("async Task M() { var work = Task.Run(() => { }); await work; Task.Delay(1); }")]
        [InlineData("void M(AsnWriter writer) { writer.PushSequence(); writer.PopSequence(); }")]
        [InlineData("void M(List<int> numbers) { foreach (var x in numbers) { } }")]
        [InlineData("void M() { new object(); var text = new string('a', 1); }")]
        // a chain that gives its receiver back
        [InlineData("class Builder : IDisposable { public Builder With(int x) => this; public void Dispose() { } } void M() { using var b = new Builder(); b.With(1); }")]
        public async Task NewDisposable_Should_BeSilent_WhenEachPathHasAnOwner(string member)
        {
            // Act
            var messages = await AnalyzerHarness.RunMessagesAsync(new DisposableWithoutOwnerAnalyzer(), Prelude + "public class C { " + member + " }");

            // Assert
            Assert.Empty(messages);
        }

        // the buffers and the open reads of Primitives/ have stricter rules (HMD007 to HMD010): one defect, one report
        [Theory]
        [InlineData("void M() { var key = DevOnBike.Heimdall.Primitives.SafeByteArray.Create(32); }", 0)]
        [InlineData("void M(DevOnBike.Heimdall.Primitives.SealedSecret secret) { var open = secret.Open(); }", 0)]
        [InlineData("void M() { var vault = DevOnBike.Heimdall.Primitives.SecretVault.Create(); }", 1)]
        public async Task NewDisposable_Should_LeaveTheBuffersToTheirOwnRules(string member, int expected)
        {
            // Act
            var ids = await AnalyzerHarness.RunAsync(new DisposableWithoutOwnerAnalyzer(), Prelude + "public class C { " + member + " }", withLibrary: true);

            // Assert
            Assert.Equal(Enumerable.Repeat(DisposableWithoutOwnerAnalyzer.DiagnosticId, expected), ids);
        }

        // --- HMD020 ---

        [Theory]
        [InlineData("Key M() { using var key = new Key(); return key; }", "the caller gets it disposed")]
        [InlineData("IDisposable M(bool x) { using (var key = new Key()) { return x ? key : null; } }", "the caller gets it disposed")]
        [InlineData("async Task<Key> M() { await using var key = new Key(); return key; }", "the caller gets it disposed")]
        [InlineData("TextReader M(string path) { using var file = File.OpenRead(path); return new StreamReader(file); }", "the caller gets it disposed")]
        [InlineData("Task<Key> M() { using var key = new Key(); return Task.FromResult(key); }", "the caller gets it disposed")]
        [InlineData("private Key _key; void M() { using var key = new Key(); _key = key; }", "'_key' then holds a disposed object")]
        [InlineData("private Key _key; void M() { using var key = new Key(); _key ??= key; }", "'_key' then holds a disposed object")]
        [InlineData("private Holder _holder; void M() { using var key = new Key(); _holder = new Holder(key); }", "'_holder' then holds a disposed object")]
        [InlineData("public Key Own { get; set; } void M() { using var key = new Key(); Own = key; }", "'Own' then holds a disposed object")]
        [InlineData("private Key[] _keys; void M() { using var key = new Key(); _keys[0] = key; }", "'_keys' then holds a disposed object")]
        [InlineData("void M(Dictionary<int, Key> keys) { using var key = new Key(); keys[1] = key; }", "then holds a disposed object")]
        [InlineData("void M(ref Key target) { using var key = new Key(); target = key; }", "'target' then holds a disposed object")]
        [InlineData("void M() { Key outer; using (var key = new Key()) { outer = key; } outer.Sign(null); }", "'outer' then holds a disposed object")]
        [InlineData("Task<byte[]> M() { using var key = new Key(); return key.SignAsync(null); }", "make the method 'async'")]
        [InlineData("Task M() { using var key = new Key(); return Work.UseAsync(key); }", "make the method 'async'")]
        [InlineData("Task M() { using var key = new Key(); return Task.WhenAll(Work.UseAsync(key), Task.CompletedTask); }", "make the method 'async'")]
        [InlineData("Task M() { using var key = new Key(); return Task.Run(() => key.Sign(null)); }", "make the method 'async'")]
        public async Task DisposedObject_Should_BeReported_WhenItLeavesItsMethod(string member, string expected)
        {
            // Act
            var messages = await AnalyzerHarness.RunMessagesAsync(new DisposedValueLeavesMethodAnalyzer(), Prelude + "public class C { " + member + " }");

            // Assert
            Assert.Contains(expected, Assert.Single(messages), StringComparison.Ordinal);
        }

        [Theory]
        [InlineData("byte[] M() { using var key = new Key(); return key.Sign(null); }")]
        [InlineData("int M() { using var key = new Key(); return key.Size; }")]
        [InlineData("async Task<byte[]> M() { using var key = new Key(); return await key.SignAsync(null); }")]
        [InlineData("async Task M() { using var key = new Key(); await Work.UseAsync(key); }")]
        // computed before the method ends
        [InlineData("Task<byte[]> M() { using var key = new Key(); return Task.FromResult(key.Sign(null)); }")]
        [InlineData("Task<byte[]> M() { using var key = new Key(); return Task.FromResult(Work.Hash(key)); }")]
        [InlineData("Plain M() { using var key = new Key(); return new Plain(key); }")]
        // another object, and another function
        [InlineData("Key M() { using var key = new Key(); return key.Clone(); }")]
        [InlineData("Key M() { var key = new Key(); return key; }")]
        [InlineData("void M() { Func<Key> make = () => { var key = new Key(); return key; }; using var other = make(); }")]
        [InlineData("void M() { using var key = new Key(); var same = key; same.Sign(null); }")]
        [InlineData("void M() { using var key = new Key(); Key same; same = key; same.Sign(null); }")]
        [InlineData("void M() { using var key = new Key(); var holder = new Holder { Key = key }; }")]
        [InlineData("void M(Key given) { using var key = new Key(); given = key; }")]
        public async Task DisposedObject_Should_BeSilent_WhenTheWorkEndsInTheMethod(string member)
        {
            // Act
            var messages = await AnalyzerHarness.RunMessagesAsync(new DisposedValueLeavesMethodAnalyzer(), Prelude + "public class C { " + member + " }");

            // Assert
            Assert.Empty(messages);
        }

        // --- HMD021 ---

        [Theory]
        [InlineData("public class C { private readonly Key _key = new Key(); }", "'C' makes the 'Key' in '_key' and has no 'Dispose'")]
        [InlineData("public class C { private readonly Key _key; public C() { _key = Key.Create(); } }", "'C' makes the 'Key' in '_key' and has no 'Dispose'")]
        [InlineData("public class C { private readonly Key _key; public C(Key key) { _key = key ?? new Key(); } }", "'C' makes the 'Key' in '_key' and has no 'Dispose'")]
        [InlineData("public class C { private Key _key; private Key Get() => _key ??= new Key(); }", "'C' makes the 'Key' in '_key' and has no 'Dispose'")]
        [InlineData("public class C { public Key Own { get; } = new Key(); }", "'C' makes the 'Key' in 'Own' and has no 'Dispose'")]
        [InlineData("public class C { private Key _key; public async Task M() { this._key = await Key.CreateAsync(); } }", "'C' makes the 'Key' in '_key' and has no 'Dispose'")]
        [InlineData("public class C : IDisposable { private readonly Key _key = new Key(); public void Dispose() { } }", "'Dispose' of 'C' does not dispose '_key'")]
        [InlineData("public class C : IDisposable { private readonly Key _a = new Key(), _b = new Key(); public void Dispose() { _a.Dispose(); } }", "'Dispose' of 'C' does not dispose '_b'")]
        [InlineData("public ref struct C { private readonly Key _key; public C(int x) { _key = new Key(); } public void Dispose() { } }", "'Dispose' of 'C' does not dispose '_key'")]
        [InlineData("public class C { private class Inner { private readonly Key _key = new Key(); } }", "'Inner' makes the 'Key' in '_key' and has no 'Dispose'")]
        [InlineData("public partial class C : IDisposable { private readonly Key _key = new Key(); } public partial class C { public void Dispose() { } }", "'Dispose' of 'C' does not dispose '_key'")]
        public async Task OwnedMember_Should_BeReported_WhenTheTypeDoesNotDisposeIt(string type, string expected)
        {
            // Act
            var messages = await AnalyzerHarness.RunMessagesAsync(new OwnedMemberAnalyzer(), Prelude + type);

            // Assert
            Assert.Contains(expected, Assert.Single(messages), StringComparison.Ordinal);
        }

        [Theory]
        [InlineData("public class C : IDisposable { private readonly Key _key = new Key(); public void Dispose() => _key.Dispose(); }")]
        [InlineData("public class C : IDisposable { private Key _key = new Key(); public void Dispose() { _key?.Dispose(); } }")]
        [InlineData("public class C : IDisposable { private Key _key = new Key(); public void Dispose() { Interlocked.Exchange(ref _key, null)?.Dispose(); } }")]
        [InlineData("public class C : IDisposable { private Key _key = new Key(); public void Dispose() { var key = _key; _key = null; key?.Dispose(); } }")]
        [InlineData("public class C : IDisposable { private Key _key = new Key(); public void Dispose() { using (_key) { } } }")]
        [InlineData("public class C : IDisposable { private Key _key = new Key(); public void Dispose() { Free(_key); } private static void Free(IDisposable x) => x.Dispose(); }")]
        [InlineData("public class C : IDisposable { private Key _key = new Key(); public void Dispose() => Dispose(true); protected virtual void Dispose(bool disposing) { if (disposing) { _key.Dispose(); } } }")]
        [InlineData("public class C : IAsyncDisposable { private readonly Key _key = new Key(); public async ValueTask DisposeAsync() => await _key.DisposeAsync(); }")]
        [InlineData("public partial class C : IDisposable { private readonly Key _key = new Key(); } public partial class C { public void Dispose() => _key.Dispose(); }")]
        // another owner made it, or it lives as long as the process
        [InlineData("public class C { private readonly Key _key; public C(Key key) { _key = key; } }")]
        [InlineData("public class C { private static readonly Key Shared = new Key(); }")]
        [InlineData("public class C { private readonly Task _work = Task.Run(() => { }); private readonly object _gate = new object(); }")]
        [InlineData("public class C { private Key _key; public void M(Stack<Key> keys) { _key = keys.Pop(); } }")]
        // the base type owns its member, and another object owns its own
        [InlineData("public class B : IDisposable { protected Key Own; public void Dispose() => Own.Dispose(); } public class C : B { public C() { Own = new Key(); } }")]
        [InlineData("public class C { public Key Own { get; init; } public C Copy() => new C { Own = new Key() }; }")]
        [InlineData("public class C { public void M(Holder holder) { holder.Key = new Key(); } public Holder N() => new Holder { Key = new Key() }; }")]
        public async Task OwnedMember_Should_BeSilent_WhenTheTypeDisposesItOrDoesNotOwnIt(string type)
        {
            // Act
            var messages = await AnalyzerHarness.RunMessagesAsync(new OwnedMemberAnalyzer(), Prelude + type);

            // Assert
            Assert.Empty(messages);
        }

        // --- HMD022 ---

        [Theory]
        [InlineData("public void M(Stream input) { input.Dispose(); }", "'input' belongs to the caller of this method, and the method disposes it")]
        [InlineData("public void M(Stream input) { input?.Close(); }", "'input' belongs to the caller")]
        [InlineData("public void M(Stream input) { using (input) { } }", "'input' belongs to the caller")]
        [InlineData("public void M(Stream input) { using var x = input; }", "'input' belongs to the caller")]
        [InlineData("public async Task M(Stream input) { await using var x = input; }", "'input' belongs to the caller")]
        [InlineData("public async Task M(Stream input) { await input.DisposeAsync(); }", "'input' belongs to the caller")]
        [InlineData("protected void M(Key key) { key.Dispose(); }", "'key' belongs to the caller")]
        [InlineData("public C(Key key) { key.Dispose(); }", "'key' belongs to the caller")]
        [InlineData("public void M(Holder options) { options.Key.Dispose(); }", "'options.Key' belongs to the caller")]
        [InlineData("public void M(Holder options) { options?.Key?.Dispose(); }", "'options.Key' belongs to the caller")]
        [InlineData("public string M(Stream input) { using var reader = new StreamReader(input); return reader.ReadToEnd(); }", "the 'StreamReader' closes it")]
        [InlineData("public string M(Stream input) { using (var reader = new StreamReader(input)) { return reader.ReadToEnd(); } }", "the 'StreamReader' closes it")]
        [InlineData("public void M(Stream input, ICryptoTransform t) { using var x = new CryptoStream(input, t, CryptoStreamMode.Read, leaveOpen: false); }", "the 'CryptoStream' closes it")]
        [InlineData("public void M(Stream input) { using var x = new StreamReader(input, null, true, 16); }", "the 'StreamReader' closes it")]
        [InlineData("public void M(Stream input) { using var x = new StreamReader(input, bufferSize: 16); }", "the 'StreamReader' closes it")]
        public async Task ObjectOfTheCaller_Should_BeReported_WhenAVisibleMethodDisposesIt(string member, string expected)
        {
            // Act
            var messages = await AnalyzerHarness.RunMessagesAsync(new ForeignDisposableAnalyzer(), Prelude + "public class C { " + member + " }");

            // Assert
            Assert.Contains(expected, Assert.Single(messages), StringComparison.Ordinal);
        }

        [Theory]
        [InlineData("public string M(Stream input) { using var reader = new StreamReader(input, leaveOpen: true); return reader.ReadToEnd(); }")]
        [InlineData("public void M(Stream input, bool keep) { using var reader = new StreamReader(input, leaveOpen: keep); }")]
        [InlineData("public void M(Stream input) { using var copy = new MemoryStream(); input.CopyTo(copy); }")]
        [InlineData("public void M(string path) { using var reader = new StreamReader(path); }")]
        [InlineData("public void M(Key key) { using var copy = key.Clone(); key.Clone().Dispose(); }")]
        [InlineData("public void M(Key key) { using var holder = new Holder(key); }")]
        // code of the library gives the object, so the two places belong together
        [InlineData("private void M(Key key) { key.Dispose(); } internal void N(Key key) { using (key) { } }")]
        [InlineData("public void M() { void Free(Key key) => key.Dispose(); using var x = new Key(); Free(x); }")]
        // the method made another object for the name
        [InlineData("public void M(Key key) { key = key.Clone(); key.Dispose(); }")]
        [InlineData("public static void DisposeAll(Key key) { key.Dispose(); }")]
        public async Task ObjectOfTheCaller_Should_BeSilent_WhenItStaysOpenOrHasAnotherOwner(string member)
        {
            // Act
            var messages = await AnalyzerHarness.RunMessagesAsync(new ForeignDisposableAnalyzer(), Prelude + "public class C { " + member + " }");

            // Assert
            Assert.Empty(messages);
        }

        [Fact]
        public async Task ObjectOfTheCaller_Should_BeSilent_InATypeThatNoCallerSees()
        {
            // Act
            var ids = await AnalyzerHarness.RunAsync(new ForeignDisposableAnalyzer(), Prelude + "internal class C { public void M(Key key) { key.Dispose(); } }");

            // Assert
            Assert.Empty(ids);
        }
    }
}
