using System.Reflection;
using DevOnBike.Heimdall.Primitives;

namespace DevOnBike.Security.Tests
{
    /// <summary>
    /// What a user of the package sees of <c>Sources/Main/Primitives</c>, member by member. The public part is small on
    /// purpose: a vault, its secrets, one read, one option, and the two buffers for one method. Everything else is
    /// internal. A new public member is a promise to every user, so it fails here first; write it into the list only
    /// when a user needs it.
    /// </summary>
    public sealed class PrimitivesPublicApiTests
    {
        private static readonly string[] Expected =
        [
            "SafeByteArray: Create(Int32)",
            "SafeByteArray: Dispose()",
            "SafeByteArray: Length { get; }",
            "SafeByteArray: ReadOnlySpan { get; }",
            "SafeByteArray: Span { get; }",
            "SafeByteArray: new(Byte[])",
            "SafeByteArray: op_Implicit(SafeByteArray) -> Byte[]",
            "SafeByteArray: op_Implicit(SafeByteArray) -> ReadOnlySpan<Byte>",
            "SafeByteArray: op_Implicit(SafeByteArray) -> Span<Byte>",
            "SafeByteSpan: Buffer { get; }",
            "SafeByteSpan: Dispose()",
            "SafeByteSpan: Length { get; }",
            "SafeByteSpan: ReadOnlySpan { get; }",
            "SafeByteSpan: new(Span<Byte>)",
            "SafeByteSpan: op_Implicit(SafeByteSpan) -> ReadOnlySpan<Byte>",
            "SafeByteSpan: op_Implicit(SafeByteSpan) -> Span<Byte>",
            "SealedSecret: Dispose()",
            "SealedSecret: Length { get; }",
            "SealedSecret: Open()",
            "SealedSecret: WriteSecretIntoBuffer(ArraySegment<Byte>)", // of ISecret: each primitive of the library reads its key with it
            "SecretAccess: Dispose()",
            "SecretAccess: Length { get; }",
            "SecretAccess: Span { get; }",
            "SecretProtection: ExcludedFromCoreDump",
            "SecretProtection: GuardPages",
            "SecretProtection: LockedInMemory",
            "SecretProtection: NoAccessAtRest",
            "SecretProtection: None",
            "SecretProtection: SystemPages",
            "SecretVault: Create(SecretVaultOptions)",
            "SecretVault: Dispose()",
            "SecretVault: Protection { get; }",
            "SecretVault: Seal(ReadOnlySpan<Byte>)",
            "SecretVault: SealRandom(Int32)",
            "SecretVaultOptions: Required { get; init; }",
            "SecretVaultOptions: new()",
        ];

        [Fact]
        public void ThePublicMembers_Should_BeTheseAndNoOthers()
        {
            // Act
            var types = typeof(SecretVault).Assembly.GetExportedTypes().Where(type => type.Namespace == typeof(SecretVault).Namespace).ToList();
            var members = types.SelectMany(Members).Order(StringComparer.Ordinal).ToList();

            // Assert
            Assert.Equal(Expected.Order(StringComparer.Ordinal), members);

            // no type that a user can derive from: a protected member would be public too, and the list does not show one
            Assert.All(types, type => Assert.True(type.IsSealed, type.Name));
        }

        private static IEnumerable<string> Members(Type type)
        {
            const BindingFlags OfThisType = BindingFlags.Public | BindingFlags.Instance | BindingFlags.Static | BindingFlags.DeclaredOnly;

            foreach (var constructor in type.GetConstructors(OfThisType))
            {
                yield return $"{type.Name}: new({Parameters(constructor)})";
            }

            foreach (var property in type.GetProperties(OfThisType))
            {
                yield return $"{type.Name}: {property.Name} {{ {Accessors(property)} }}";
            }

            foreach (var raised in type.GetEvents(OfThisType))
            {
                yield return $"{type.Name}: event {raised.Name}";
            }

            foreach (var field in type.GetFields(OfThisType).Where(field => !field.IsSpecialName))
            {
                yield return $"{type.Name}: {field.Name}";
            }

            foreach (var method in type.GetMethods(OfThisType))
            {
                if (method.Name.StartsWith("op_", StringComparison.Ordinal))
                {
                    yield return $"{type.Name}: {method.Name}({Parameters(method)}) -> {Name(method.ReturnType)}";
                }
                else if (!method.IsSpecialName)
                {
                    yield return $"{type.Name}: {method.Name}({Parameters(method)})";
                }
            }

            foreach (var nested in type.GetNestedTypes(OfThisType))
            {
                yield return $"{type.Name}: type {nested.Name}";
            }
        }

        private static string Accessors(PropertyInfo property)
        {
            var accessors = new List<string>();

            if (property.GetGetMethod() is not null)
            {
                accessors.Add("get;");
            }

            if (property.GetSetMethod() is { } setter)
            {
                var onlyAtCreation = setter.ReturnParameter.GetRequiredCustomModifiers().Contains(typeof(System.Runtime.CompilerServices.IsExternalInit));

                accessors.Add(onlyAtCreation ? "init;" : "set;");
            }

            return string.Join(" ", accessors);
        }

        private static string Parameters(MethodBase method)
        {
            return string.Join(", ", method.GetParameters().Select(parameter => Name(parameter.ParameterType)));
        }

        private static string Name(Type type)
        {
            return type.IsGenericType
                ? $"{type.Name[..type.Name.IndexOf('`')]}<{string.Join(", ", type.GetGenericArguments().Select(Name))}>"
                : type.Name;
        }
    }
}
