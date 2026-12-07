using DevOnBike.Heimdall.Cryptography;
using DevOnBike.Heimdall.Cryptography.Abstractions;

namespace DevOnBike.Security.Tests.Cryptography
{
    public sealed class AesKeyWrapTests
    {
        public static TheoryData<IKeyWrapper> Wrappers()
        {
            var data = new TheoryData<IKeyWrapper> { new BouncyCastleAesKeyWrap() };
#if NET11_0_OR_GREATER
            data.Add(new MicrosoftAesKeyWrap());
#endif
            return data;
        }

        [Theory]
        [MemberData(nameof(Wrappers))]
        public void WrapPadded_Should_MatchRfc5649TestVector(IKeyWrapper wrapper)
        {
            // RFC 5649, section 6, example 1 (192-bit KEK, 20-byte key data).
            var kek = Convert.FromHexString("5840df6e29b02af1ab493b705bf16ea1ae8338f4dcc176a8");
            var keyData = Convert.FromHexString("c37b7e6492584340bed12207808941155068f738");
            var expected = Convert.FromHexString(
                "138bdeaa9b8fa7fc61f97742e72248ee5ae6ae5360d1ae6a5f54f373fa543b6a");

            var wrapped = wrapper.Wrap(kek, keyData);

            Assert.Equal(expected, wrapped);
        }

        [Theory]
        [MemberData(nameof(Wrappers))]
        public void WrapThenUnwrap_Should_Roundtrip(IKeyWrapper wrapper)
        {
            var kek = new byte[32];
            Random.Shared.NextBytes(kek);

            var key = new byte[32];
            Random.Shared.NextBytes(key);

            var wrapped = wrapper.Wrap(kek, key);
            var unwrapped = wrapper.Unwrap(kek, wrapped);

            Assert.Equal(key, unwrapped);
            Assert.NotEqual(key, wrapped);
        }

        [Theory]
        [MemberData(nameof(Wrappers))]
        public void Unwrap_Should_Throw_ForTamperedData(IKeyWrapper wrapper)
        {
            var kek = new byte[32];
            var key = new byte[24];

            var wrapped = wrapper.Wrap(kek, key);
            wrapped[0] ^= 0xFF;

            Assert.ThrowsAny<Exception>(() => wrapper.Unwrap(kek, wrapped));
        }

#if NET11_0_OR_GREATER
        [Fact]
        public void BouncyCastle_And_Microsoft_Should_BeInteroperable()
        {
            var kek = new byte[32];
            Random.Shared.NextBytes(kek);

            var key = new byte[19]; // arbitrary length exercises the padding path
            Random.Shared.NextBytes(key);

            var bc = new BouncyCastleAesKeyWrap();
            var ms = new MicrosoftAesKeyWrap();

            Assert.Equal(key, ms.Unwrap(kek, bc.Wrap(kek, key)));
            Assert.Equal(key, bc.Unwrap(kek, ms.Wrap(kek, key)));
        }
#endif
    }
}
