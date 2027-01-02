using System.Reflection;
using System.Runtime.ExceptionServices;
using System.Security.Cryptography;
using DevOnBike.Heimdall.Cryptography;
using DevOnBike.Heimdall.Exceptions;
using DevOnBike.Heimdall.Primitives;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Parameters;

namespace DevOnBike.Security.Tests
{
    /// <summary>
    /// The exception types of the library: what a caller can rely on (the base type, so that an earlier <c>catch</c>
    /// still works), and that each static method raises the type that declares it.
    /// </summary>
    public sealed class ExceptionTypesTests
    {
        // the type of the platform for that kind of failure, which 11.2.0 raised where it had the failure already
        private static readonly Dictionary<Type, Type> BaseTypes = new()
        {
            [typeof(DamagedSecretException)] = typeof(CryptographicException),
            [typeof(InvalidCiphertextException)] = typeof(CryptographicException),
            [typeof(InvalidPfxException)] = typeof(CryptographicException),
            [typeof(InvalidTimestampException)] = typeof(CryptographicException),
            [typeof(MalformedPdfException)] = typeof(FormatException),
            [typeof(PdfSignatureSizeException)] = typeof(InvalidOperationException),
            [typeof(SecretProtectionException)] = typeof(InvalidOperationException),
            [typeof(TimestampTimeoutException)] = typeof(TaskCanceledException),
            [typeof(UnsupportedAlgorithmException)] = typeof(NotSupportedException),
            [typeof(UnsupportedPdfException)] = typeof(NotSupportedException),
            [typeof(UnsupportedPlatformException)] = typeof(PlatformNotSupportedException),
            [typeof(UnusableKeyException)] = typeof(CryptographicException)
        };

        public static TheoryData<string, string> Methods()
        {
            var rows = new TheoryData<string, string>();

            foreach (var method in BaseTypes.Keys.SelectMany(StaticMethods))
            {
                rows.Add(method.DeclaringType!.Name, method.Name);
            }

            return rows;
        }

        [Fact]
        public void EachType_Should_DeriveFromTheEarlierType_AndShowNothingElse()
        {
            // Arrange
            var declared = typeof(MalformedPdfException).Assembly.GetTypes().Where(x => typeof(Exception).IsAssignableFrom(x)).ToHashSet();

            // Assert: no exception type of the library is missing in the table, also not one that is internal
            Assert.Equal(declared, BaseTypes.Keys.ToHashSet());

            foreach (var (type, baseType) in BaseTypes)
            {
                Assert.Equal(baseType, type.BaseType);
                Assert.True(type.IsPublic && type.IsSealed, type.Name);
                Assert.Equal("DevOnBike.Heimdall.Exceptions", type.Namespace);

                // the library makes them; a caller catches them and reads what each exception has
                Assert.All(type.GetConstructors(BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic), x => Assert.True(x.IsPrivate, type.Name));
                Assert.Empty(type.GetMembers(BindingFlags.Public | BindingFlags.Instance | BindingFlags.Static | BindingFlags.DeclaredOnly));
            }
        }

        // `throw new("...")` inside an exception type makes a System.Exception, and it compiles
        [Theory]
        [MemberData(nameof(Methods))]
        public void EachStaticMethod_Should_RaiseItsOwnType_WithATextOfOneLine(string typeName, string methodName)
        {
            // Arrange
            var method = BaseTypes.Keys.SelectMany(StaticMethods).Single(x => x.DeclaringType!.Name == typeName && x.Name == methodName);
            var cause = new EndOfStreamException("the cause\r\n   at Library.Method()"); // a library can write its stack trace there

            if (method.Name == "ThrowIfNoAesGcm" && AesGcm.IsSupported)
            {
                Invoke(method, []);

                return; // no system that runs the tests is without AES-GCM: the text has no test
            }

            // Act
            var raised = Record.Exception(() => Invoke(method, method.GetParameters().Select(x => Failing(x, cause)).ToArray()));

            // Assert
            Assert.NotNull(raised);
            Assert.Equal(method.DeclaringType, raised.GetType());
            Assert.NotEqual(string.Empty, raised.Message);
            Assert.DoesNotContain('\n', raised.Message);
            Assert.DoesNotContain("Library.Method", raised.Message, StringComparison.Ordinal);
            Assert.DoesNotContain("Exception of type", raised.Message, StringComparison.Ordinal); // the text of an exception without one

            if (method.GetParameters().Any(x => x.ParameterType == typeof(Exception)))
            {
                Assert.Same(cause, raised.GetBaseException());
            }
        }

        [Theory]
        [MemberData(nameof(Methods))]
        public void EachThrowIf_Should_DoNothing_WhenTheConditionDoesNotHold(string typeName, string methodName)
        {
            // Arrange
            var method = BaseTypes.Keys.SelectMany(StaticMethods).Single(x => x.DeclaringType!.Name == typeName && x.Name == methodName);

            // Act, Assert: a method that returns the exception has no condition, and its name does not promise one
            if (method.ReturnType != typeof(void))
            {
                Assert.Equal(method.DeclaringType, method.ReturnType);
                Assert.DoesNotContain("ThrowIf", method.Name, StringComparison.Ordinal);

                return;
            }

            Assert.StartsWith("ThrowIf", method.Name, StringComparison.Ordinal);
            Invoke(method, method.GetParameters().Select(Passing).ToArray());
        }

        private static IEnumerable<MethodInfo> StaticMethods(Type type)
        {
            return type.GetMethods(BindingFlags.Static | BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.DeclaredOnly);
        }

        private static void Invoke(MethodInfo method, object[] arguments)
        {
            object made;

            try
            {
                made = method.Invoke(null, arguments);
            }
            catch (TargetInvocationException exception)
            {
                ExceptionDispatchInfo.Throw(exception.InnerException!);

                throw;
            }

            if (made is Exception returned)
            {
                throw returned;
            }
        }

        private static object Failing(ParameterInfo parameter, Exception cause)
        {
            return parameter.ParameterType switch
            {
                var x when x == typeof(bool) => true,
                var x when x == typeof(Exception) => cause,
                var x when x == typeof(string) => "value",
                var x when x == typeof(int) || x == typeof(int?) => parameter.Name == "reserved" ? 1 : 2,
                var x when x == typeof(long) => 2L,
                var x when x == typeof(byte) => (byte)2,
                var x when x == typeof(TimeSpan) => TimeSpan.FromSeconds(2),
                var x when x == typeof(SecretProtection) => SecretProtection.LockedInMemory,
                var x when x == typeof(IReadOnlyList<string>) => new[] { "/A", "/B" },
                var x when x == typeof(AsymmetricKeyParameter) => new Ed25519PrivateKeyParameters(new byte[32]),
                var x => throw new InvalidOperationException("no value for a parameter of the type " + x.Name)
            };
        }

        private static object Passing(ParameterInfo parameter)
        {
            return parameter.ParameterType switch
            {
                var x when x == typeof(bool) => false,
                var x when x == typeof(int) => 1, // a signature that fills the reserved space exactly is not too long
                var x when x == typeof(SecretProtection) => SecretProtection.None,
                // ThrowIfKeyIsUnfit takes the defect itself, and null where there is none
                _ => parameter.Member.Name == "ThrowIfKeyIsUnfit" ? null : Failing(parameter, null)
            };
        }
    }
}
