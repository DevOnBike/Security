namespace DevOnBike.Security.Tests.Pqc
{
    /// <summary>
    /// Ciphertexts of the hybrid schemes as they were written BEFORE the derived key was bound to the two
    /// encapsulations. Made on 2026-12-22 with the code of commit <c>b0e2115</c> (the last one before the key was
    /// bound). <see cref="HybridKeyBindingTests"/> reads them to prove that data written by earlier versions is
    /// still readable, and that the strict mode refuses it.
    /// <para>
    /// The keys in this file are throw-away test keys, generated for these vectors only. They protect nothing.
    /// </para>
    /// Every value is Base64, except the three key names.
    /// </summary>
    internal static class HybridLegacyVectors
    {
        // the message and the associated data of the envelope

        public const string Plaintext = "bGVnYWN5IGh5YnJpZCBwYXlsb2FkLCBtYWRlIGJlZm9yZSAxMS4yLjA=";

        public const string Aad = "cmVjb3JkLTc=";

        // recipient keys: EC P-256 (PKCS#8 / SubjectPublicKeyInfo)

        public const string EcName = "ECDH";

        public const string EcPrivate =
            "MIGTAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBHkwdwIBAQQgxu2srDyFgRa7Jos9SQeJZbNNUYlCEH919LURBU+Lqx+gCgYI" +
            "KoZIzj0DAQehRANCAASexGenE1x3RcrpD6hyNAJENVhU/KwSvWmRaXeQwHWrXsFZA5+q/zrgFQwN8KXX/cPW9ToOEpqOSGgm" +
            "Z54jh4wy";

        public const string EcPublic =
            "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEnsRnpxNcd0XK6Q+ocjQCRDVYVPysEr1pkWl3kMB1q17BWQOfqv864BUMDfCl" +
            "1/3D1vU6DhKajkhoJmeeI4eMMg==";

        // recipient key: X25519 (PKCS#8; decryption needs the private key only)

        public const string XName = "X25519";

        public const string XPrivate =
            "MFECAQEwBQYDK2VuBCIEIGjtSpUVvFVtMzeEZkNTvKmJJWcrqQbhIYIC50Aecpt4gSEA65eWdfLwtu+AqTgLo3cOsuYy6VVG" +
            "uWzGExgr3mpBkWA=";

        // recipient keys: ML-KEM-768

        public const string KemName = "ML-KEM-768";

        public const string KemPrivate =
            "MIIJvgIBADALBglghkgBZQMEBAIEggmqMIIJpgRAKuPdvGs7OLvLHexdzQzgSQlbDv9dVAZfO1GIrAv9Qmn+qT4LrJxCQnMA" +
            "zV+uv/vgwLxK5/wyQPmz29ddJxUThASCCWCipJPyW8cltq3XNiZe92GjJjXPKcBdxreB1aF6Y78WA3Sj3MtmVUswe4/P0AxH" +
            "k7xPxjC4xrzZm2nz5214W2qEbAdcBZ+7d6ezRUar7ATjvHNDmILyEUmMkCuZHEwTtEUwBga19M1TFnsw6gbkxQPqKhw+TII3" +
            "3FN5gmHBO2AFgZDWiQ4zmW7I8FAgMI7Y6s5Vab5310eHKL7EuRu4ITtR127Hwob9WLRzV07MrIGH4C7uuDDi1aVlRmv54xqI" +
            "8Wq1R2o8QhbSyly4+G7ykSUztKVPTCMNSpg0MxEHpE4FY0d3iRkntnmC/DtpxG1k4SgS14xSJbS/hWtOl6WCph31pQJk819q" +
            "64q+pGZYG8cjWobLNCyAwlNt9qqZenmXoJpBWidX0ct+Z0bLlLS0oFCqFQoN8kSZXFdVp4pfiAVYy1qR12hINZzXaKItNwz3" +
            "ZqceqZx9kSgJZl0WlnSyF3Ik/MsTu6VVQDM1RoNhI2qeRwR46pjjFcuDrCyiA1uO8XmPw57eQJftJRh/PG2D6M4uUmr+rJQw" +
            "mL5AORjBQisKtz7iARUf3J/uK46AtZl/mhaJEIaiTBKFJrVYfGcz8H7cyFYrIgLilQbnBdAn7M6GmmleNhpT5aHM8Kk0Czu3" +
            "y16zgCtc+FR2NZDstZ3zI1hqigmmkV2aDARTbA3izGwHwrla9FdHwZJxKI/aC2mFGCtRiLV5kEmT0kCLkTaDQEhoBahvKBjG" +
            "aEZeh6Iea3OCZD07oAercDWdWXryQG76Ekrqwg2iMB4iEVBsZwrXSHTv0s6Yw3Wg+A5GlYxjtwwqNwbdu1ranLzFQC6yt3FO" +
            "2HyTsJ83mJMK1pJHZjvBPMp4W6oRt5Vol43RYgDVGs0Xoh3qcjCmALx1ZXtjdB0t9AQrN5PFQA6qGRW2RLPg2RypMwrJ4Kzk" +
            "Sa5uUHgI0EKSG3PvEI5hI1Wz2K9h4qr2ABojZoluYHoQK2M8uAlhkMxKV2PwFo9iGE0FJYpQcH/O9qqqSViQEaWtTD5vSKh6" +
            "SBn2oXc3SjOTjDct0psWIj+1UXv+2UHOg1B38rNxPH3BIcsegWpBVTJTMpwAIUOk2JjYFYFVqb2rN3m/2HyXJzXBMB1a9gXh" +
            "8LoLqUx3QTExV6lWy3YK+W7CRsTeFhbPS5thsy20dkVRyw4tBpYqSZjWd454kJfeOisS92NVRLvMbAG0GWWp+7S+VHtryy2a" +
            "UTwrGwkmU2ExU1CkJMQw1EiRzEeekD1bXMQU/BDIWrWhaLyfh7K9c6Brk7MhM7aw1bfZYWDE+Ra7K0ZJChZMuHg5hTpujDIh" +
            "CCfUgwK81cTvB1dbsg87MjzkohRbuCa8tg/xe2HK0zvgKW6hBVmZxoi4KJ1baZaiOpfsyc4J7HCyVISfk2SWnFAvobTtfEBS" +
            "QMzCgXBei4yYaDQFxQ1qlqMyEMjhkMn1G21FaIz51xD5K667N0nwNHRpOC9X6z4YNJIz1GSP7FepqAVacqws2xL+wVSnXGLG" +
            "Sh6Fhrw6lgxW2UbW0GRo21NkKZoP5y7AugEsMIV+ICV+hV/vkXBH8oNF2EV8FqDw0wevMGCuNk4vlYEtWYpuaGz7ZEiYMFxb" +
            "q5UQJYxt8yQmozYy40FbJ4E/gkxmlScYMqX+jA/2QgdWfMJ0w4EpYifoW5gXwRXWUYGMhaDSxQFMkGDw4j/ZcZb4O6bww5rd" +
            "A14RJKcm4y0r+8XmdnY0MgKUJg7/8p1MvMBuUjLVRySTKMJIYiNedQGPM3namAhlOkanlVv2RY6qs1JQ+oAw9lnVbE5+lDER" +
            "6TOh11mm9WJNyhNmklvhNDrrnABVJwo3rFmT4rEpjGas1U5G4ibioaE4RBs3Izu24sgRLEwXnMsRJzXVIUB9F68v2StYY5nZ" +
            "KBgwuGlQx0IHKnXy0kjpRG4jGVeYRBLndlo8M5OrezIM9JWVmoneqFFsd7WYx5B9IcfacgAqm0BQR2wX48rCWB0l9ad4MkY0" +
            "E1TSWDYd285ofBBKwCerdqUeaUhDxcmY5qLKIQo6ORirYIk9XEFrnMVBWCOcUz+YA6zeZX8OwZRdKUyiZ6nZ5GkJc5Hzw1VB" +
            "8ZUjmE64xpNLyLBm8KQ64kl9jG0GM5MC96cZQp21IiNwQHU9Git2cKP152VzCltsG1PeKnugaHXY62t36GLZNp5J5zpY4XSw" +
            "qzEDHDcoPG18xWT9h8PFl7AgeMmOwy/u+nYSk8eJUVmtYh319Lwp3HX8IKgxhWT3YFW7NX+YYItHmFb2WBb8s7VPqVYUWm51" +
            "W1Stmcf9hDB8G8aUlUDA04GHc6LeSxi79HXEuKquHCjWIBwTykBr6wOiA0mwGjusYx75YEQr8nd27KfykCr/8yttEiFSTCtk" +
            "IL7SzLFf+R1Xw3FogLFtuFS7dGJr4pWFK3agCkx0oyzq9cZssMCBsUBIJbQk58IxIGLyklGmwr1CJVSRxnAPahxOImxZOptV" +
            "OcV/AR/dewWJcQ27A8lwJ7WmzBm665L2Kbs/DBgIy56MllsdHAM/cmMRgiZT+XqBxkr51b+FUYRm1JqctFljegnNBxcv8z3M" +
            "NFJmMgfHWsDoFTTcIKgJ2GLyxyd1O4IQaE75khpVklP5nKQzuqZxBLPcCmExxlCu4pr+PA244jEXe4hsu3tg8grkxbxTuC/H" +
            "FIJrCnUY5r9OJ5BBwoMZSRzN4cRIQwiT8EfwocAH9APGu54J6FFHu6y+VZcGF7LMJFNy611Q06Jb9aOKV3DNnE1PU4XUbDvH" +
            "E06FASz1jFWk4GZv1DjDhHL0Nq1kJC8neh8YgUQ2ZpY5CCAtisEE7FbUUoTlol5p0ruahVDZiDsRxWVxVsoBgiWsLFABhFYR" +
            "S6vd1RdkM2DCCqQ6mlPBoXGU8FojyDGXCoohfLwHCcC+2nsHQjza+CEWY6UI60v21lxHCEFinH3WSFCvdX35mjo+gnS8Nbz+" +
            "JLnp1pCX4cxYRHIRkGsvWb+ZZSuFtrZFl2NFIisXaW5po3ycEgBBgWMFCk0SAHOSK3IrV1pXOZwC/GsbgcSMkqqUeY9WIW0+" +
            "x1NbIIw6l1m2xLPjHEVvkUYt0BMLh3R4RJOUZs1YDUgdI3wNQ6ymGOqSdSbKLFPaKb1UXcw5S7lZWbHKZxtDjSm8hsj7ERFR" +
            "Jqq02ZK3cKNOlzUKZyw9oahB/qk+C6ycQkJzAM1frr/74MC8Suf8MkD5s9vXXScVE4Q=";

        public const string KemPublic =
            "MIIEsjALBglghkgBZQMEBAIDggShACwwhX4gJX6FX++RcEfyg0XYRXwWoPDTB68wYK42Ti+VgS1Zim5obPtkSJgwXFurlRAl" +
            "jG3zJCajNjLjQVsngT+CTGaVJxgypf6MD/ZCB1Z8wnTDgSliJ+hbmBfBFdZRgYyFoNLFAUyQYPDiP9lxlvg7pvDDmt0DXhEk" +
            "pybjLSv7xeZ2djQyApQmDv/ynUy8wG5SMtVHJJMowkhiI151AY8zedqYCGU6RqeVW/ZFjqqzUlD6gDD2WdVsTn6UMRHpM6HX" +
            "Wab1Yk3KE2aSW+E0OuucAFUnCjesWZPisSmMZqzVTkbiJuKhoThEGzcjO7biyBEsTBecyxEnNdUhQH0Xry/ZK1hjmdkoGDC4" +
            "aVDHQgcqdfLSSOlEbiMZV5hEEud2Wjwzk6t7Mgz0lZWaid6oUWx3tZjHkH0hx9pyACqbQFBHbBfjysJYHSX1p3gyRjQTVNJY" +
            "Nh3bzmh8EErAJ6t2pR5pSEPFyZjmosohCjo5GKtgiT1cQWucxUFYI5xTP5gDrN5lfw7BlF0pTKJnqdnkaQlzkfPDVUHxlSOY" +
            "TrjGk0vIsGbwpDriSX2MbQYzkwL3pxlCnbUiI3BAdT0aK3Zwo/XnZXMKW2wbU94qe6Boddjra3foYtk2nknnOljhdLCrMQMc" +
            "Nyg8bXzFZP2Hw8WXsCB4yY7DL+76dhKTx4lRWa1iHfX0vCncdfwgqDGFZPdgVbs1f5hgi0eYVvZYFvyztU+pVhRabnVbVK2Z" +
            "x/2EMHwbxpSVQMDTgYdzot5LGLv0dcS4qq4cKNYgHBPKQGvrA6IDSbAaO6xjHvlgRCvyd3bsp/KQKv/zK20SIVJMK2QgvtLM" +
            "sV/5HVfDcWiAsW24VLt0YmvilYUrdqAKTHSjLOr1xmywwIGxQEgltCTnwjEgYvKSUabCvUIlVJHGcA9qHE4ibFk6m1U5xX8B" +
            "H917BYlxDbsDyXAntabMGbrrkvYpuz8MGAjLnoyWWx0cAz9yYxGCJlP5eoHGSvnVv4VRhGbUmpy0WWN6Cc0HFy/zPcw0UmYy" +
            "B8dawOgVNNwgqAnYYvLHJ3U7ghBoTvmSGlWSU/mcpDO6pnEEs9wKYTHGUK7imv48DbjiMRd7iGy7e2DyCuTFvFO4L8cUgmsK" +
            "dRjmv04nkEHCgxlJHM3hxEhDCJPwR/ChwAf0A8a7ngnoUUe7rL5VlwYXsswkU3LrXVDTolv1o4pXcM2cTU9ThdRsO8cTToUB" +
            "LPWMVaTgZm/UOMOEcvQ2rWQkLyd6HxiBRDZmljkIIC2KwQTsVtRShOWiXmnSu5qFUNmIOxHFZXFWygGCJawsUAGEVhFLq93V" +
            "F2QzYMIKpDqaU8GhcZTwWiPIMZcKiiF8vAcJwL7aewdCPNr4IRZjpQjrS/bWXEcIQWKcfdZIUK91ffmaOj6CdLw1vP4kuenW" +
            "kJfhzFhEchGQay9Zv5llK4W2tkWXY0UiKxdpbmmjfJwSAEGBYwUKTRIAc5IrcitXWlc5nAL8axuBxIySqpR5j1YhbT7HU1sg" +
            "jDqXWbbEs+McRW+RRi3QEwuHdHhEk5RmzVgNSB0jfA1DrKYY6pJ1JsosU9opvVRdzDlLuVlZ";

        // HybridEncryptor ciphertext for the EC key

        public const string EcClassical =
            "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE+B7/85kcE4sb6Oe5Z3zMGsWrcQgfn97167eOrbQb5Y8B8YxB5PBZPlG1yblD" +
            "8CEDCPO41DO4aOluCHyi459mYQ==";

        public const string EcPqc =
            "9XD5Sp+KjDchwC0274D2AVglDHibKR8EUS4//SRsFiayOTVnT5Au5p2BnwczzTkbRsKL/5q/IaoN05efwEn63YCqKaQ+3OKY" +
            "QdKQW3zpcwxN8PR2ghDlr8Zwklptms95jTLryE5uSVs32DeYEztGO0rzIc8C9JIXhM4T9lKDWi1Sjnj5+cAtrTDcpXw3Agip" +
            "Vmm0fjAWEwziRTQa6rq32uOb9jJWSrC1M17WXk06/QFyuSqQ+1p4zxW8pxNPFn+OJXvKSZA1DtbVc1iUaJYXzLA721VtRgQ6" +
            "1SczqiQeSeQk8Edqry6Eaz+SNMMEZEdZ+hMS8aERwwhUnAGkxAaiWCOA+Krdx6E+gNC4QgxEzBPDQPcxmP+TW/ZRt7FhHcEZ" +
            "WMgnFu6Y6o1R5715IcDP/jz/RqS+j/F+8I1ERrURudoT8iZCbJlr5pIQ8J1qMavK2jmiaXxTpWg6Y5HJ7U/x/Mo/zL7y/SiK" +
            "ydCr5vrmrVgwZaAg5dZZY4NkR9nlTebwBQh21+pBSLaRS5RgnoXGGkpXYnoaw6v1pwg9WPg+DnF3RRjgziYDdCFC39stsK8F" +
            "hdo2N2bkKpVtZWdpt0yCGZYkP1eK0YgxaoB6THac7lDDhrgPC6kYK9BVXLUO2bg/rZR4HDcaY4kHawqu3Jb6CmyEGBpmGp++" +
            "aERgC3j46a4zIwJdB5+8htza0Jewa1fR1e5SMSS02oSt61oxbA5VTZlabRiRfMkvAuMOSZTEavCHAqF44zAvjCfTZp7mOHwG" +
            "huUq08egy+tR+DSD8Xp/UFVYhz2lHKIKbFWvTQiuXZmLuqQuirVSszh4bMi3khUPqu8hll64phuvOlsPLuvsIiqsqZ0orNdm" +
            "vgI3ZOc9igeZdrdvKUCGl7uV3UsxaRrbCGZ7Wg55CKAn/1dpaaPoavpZB6++D2eFTkD2v2+R+wgjuTNM4xNE5EqVaFrc3kmU" +
            "tBZolQtHYhZ9RzfvmBWez2Ac7g/VzPSY8oLaZONzpxar/VaWdhE+B3v2PgC6Y4W5IzgseHqO2lk1C0hAUNBQvPzAasltqCnD" +
            "Z0swMg9IW6UBFC97CvgmG0dMru8iYfQlbUSs5fusqqDPLUmQv0l2q5swuwEg4vi0LtCexe/9fKH8Ko1BKtzFgQ2UgAAUxzrm" +
            "esC0eUtDofCgNhRYNNipaRH2PJpAvg9bB2wAmABWbJI2Ya5WrTnF7etxT2vm6elCjYIzUDLfVTF3j03KUnMYfjvBmq8bO+gF" +
            "0gD/acXIGe7Do9k2Eb/YAsxAyd5iiq9aqwo3q1rkP6nJ6rTStwbkDUFGz3qTyEG7ygsoI+BL84AkN1s9ONbSfipaxn+8e1W+" +
            "rmNgbARHKjwKB7x+g3lt5tDGRmYJ2amvWDilEErlSsz4HYFEVp7pAfDl5Km7hUPbTBUn2RuFclIpdrOiEKlpXoXPosyv3E75" +
            "cnqdpYgC5+M=";

        public const string EcCiphertext = "/hwA7ELej1uMWzdFYyEdKtK+i7TBdcE0r+vY65zlLdaZzoTlB9U/hlkDi7TBbw0n381bOyhzr9g9";

        public const string EcNonce = "9Bl6zpykl0TgHFH3";

        // HybridEncryptor ciphertext for the X25519 key

        public const string XClassical = "MCowBQYDK2VuAyEAIebGDsetmS2b+VTEkXptbg/Ur2XICLtC17hSobPP8CU=";

        public const string XPqc =
            "TUQ1H92WYS/HaHPYbw7nAI7ZwwZrw4EN2N5PKOOPGbXuG9xXEERH+MUGiB1r7/xyyG0AFvI3fTg6azsvsHkHF7IJcxgQ5vdi" +
            "6yFBBMdFldPIKlDLxFLQT9sH1mSADgvvaEBQSHwpzNrZUPh+k2WSf/ZSOLcVZseq767dBKpqdBKm/NQNXzRXiiIfyPjEHfZe" +
            "RHQfUlESD+yaak/iTwKC81tplx27ZnVChxHAIuLqRvfYHy18ROacFchKgg9hTBaNedFZnU2ZtB1YPBlvz/VL8M48vEWhNZoy" +
            "gpOJmjIgkivw4MBxNZd2qsgLie/9IoVCCCvYJK+8RbrUdhh/G/PXMYt8HErH1CsFwjtNYokYJQdsrrFvKVUIAPJT9cntA4dz" +
            "dKqRsa1meqk2VS4fJkxUwydFk3huv/ssOiBlOwOSW9AcHn7gc/qP383FgCvXPQM89wxOu9Wx0leBHmyelPs9UbCQzOJZDsHR" +
            "zgQ/RYIM9ob5dPTsuuGS4BtSkj3Ipz61L2ByWwlvlD0vQ1e4/6FZLgxuh8DrEtpH158+99I0+shqyV4ShlI8myn/gNPDCndl" +
            "c4xvEFU9KtiPlg/pXvwhokwBGl1elpimFDFPXGn8ur0bKYNmgSh4kjsU7sILoUlWLApqpOq3ejC1YvgdjRIHxF4Z0q8l/g/i" +
            "KiIysD2J95vJmhG2W6pN4HgsayTo700pgBJpkaNXHi5RpCJg7cAMmHPkwcRxwI6Z+eJdN7oJF5Z37VisuOl55EKJQTEJxfH7" +
            "zp21ZHdHRLX5Mqd8c6eTCHDtlC8prdu8Fh5qQqWhXMtNSWVCYypyIB0ZXNlsljTOl1Ds64Ib7ZA2KR5SPdeSBZ9r3XBLx3Bt" +
            "iqKANfu9g4ufCq/GEwdFvNv6vVMApe3Fu50IGsY0zNbn+Q2YI81BE5dJw1Q/ajIavgYjaHOufphd8B8+7kDi/qyBJcJ/4Jb0" +
            "ZT2a3adBZys7c8RCv/IEFQm6KRmx26fG3IIpQWDpZn3cIEJ0KJ4SGZDBswMjuGq3cVpikBi2utgjfiUu4VX7mJR4oSr+ZIgb" +
            "TxOMdUFOpWk0G2+J/KPvf9Wd9eUtIv9okAQeSj5nSEQAQPhltRKFMT3G8t4CXtKheJygzHFkH1W188B9ezmQeo1gxOH2dh+y" +
            "rq1BBkXpNdFLm+IzBV3TkxVKzM9zYmbxru5Z9IYXam/vRp2IJFM0f/xC+btzX0RK4HYtngFTSvCf8TXZkOxPrxq4YiDNZGvB" +
            "VTfrzz+/0U/Aj8DO+wM50q0f8MWKO750mnKj6BILaEx1wAmYA2rh9ExuRfjF4kYUbkimyIkF9VYxjAcYTTrfuYxcHO4ObBIm" +
            "vcuMuaUMIi1BRj9AO1D9b3rqzOL6xaoi5w/JKwW2RopOOhYQq/RRpa2AzT5soEmUn3kPyHlHYtW/fFtu7fQ9bsfnNahOyT7a" +
            "439aT5klKDU=";

        public const string XCiphertext = "O+B7Ylpi898rj/2auJ9mW/U4mVDbnaULYSOhaOarSiYomskIv7VMQjM0sz2ZvPKNT+dCtKSXVho/";

        public const string XNonce = "g34cmVGV9HauwxV9";

        // PqcEnvelopedCryptoService envelope: EC + ML-KEM keys, Sp800108HmacCounterKeyDerivationFunction, MlKemEncapsulation

        public const string EnvEncapsulation =
            "V1JmE122LhOFEhO1Ug8CqpJtPwoEydjdnB2d8EIC6WT81W7AzdABBP5PVX4kYoOblXxbrXGBPViW2KtMMlV+QTMJU54ybDA+" +
            "wJqpYrEqCYt68yi7LZRH7dRJd0X846ngZu48hERs1UaOIj/E/uDcxgKqg/H4gEevcc4BpKWjPI+gm4M+F1G6YHi+e9QxoVIJ" +
            "FChgUs2U4cMQzCa9DbYaeFC2BOxy70szeyj4hPoZHa30LKlY9ssvvwfNvNk86Fsf+n5t2/bE+ZHYgvARqLkIxf69VWRzJD+o" +
            "iQHbykLsZ9RIK4waplexr/8poYr/EWKQAbBtaO61GkqZ8EFUxae3W0flTjd+ESw2hFYKUC/5NvuRSqVlSFmk7CURSxVHood6" +
            "1aOmtkkJg96Ia9uDPIkvCZLheKAFbbc2jY0yCG4y71xV3zCL5vaTVtCP50GIE3HXYQnj8okeMRde3Okiz7wQMmup5IZyL2s4" +
            "BHloF0aeVBEvRWKUz/S82NrD4PgKKFoTb924UqMptD9MfAByJJ5iIUxWimqKgvcTnBp82U6Vr+Ps4tLct2uvihI9vfNaXAH5" +
            "vDYgLHuPciqmf8/Oz/2iPQ1aqVKGKk7YDXNTRSsyfQh7OxRuYzTTz9iX2j6bcaV3RNlJ2MZuSfWvbH0Ys0KvHqpgOg0LsEyC" +
            "iWpX7xFsbyWVDg2KGU0TCp4luhejcFMJeotO4IOO2ndvgn80sksVook/czFQmHS9LEJ6R6xJO02V1EoySJVDLgjxFbrLLMg1" +
            "DOp89tTkr4BKxBLyAvglud6nW4EApg2DvDsHJrL283poIpKMIAWpD5jcSYvcMmhjomJzPyEf9Z0K5IijuzIimG2bOygHFVw/" +
            "w18MiFmWGmujgc/vxrEfc3K7IzShHopw/ShZPjBGMLJpLMVb6H4b/vi0BvRGV0Q2IVx8FS2nS9ja0bzPMizMU1kDx1p8kfVW" +
            "3jeI2ZUWSzDSe2IxvRhgN8dNBwDVLrkcClwbuSKZAl6jdxwC2yVGYUZ/upzhFUq4l+MIcat6Zvd1VPdmggnW9AQmbivtVCIE" +
            "1+7dFxwJ1wZzRw6BL4SzmoA3unMoWQ6audgefIY0yB1V4BDey66Jkmh2J0RxDXIZqusChf6kdwaUC/dx5INdxLEAF6TcmgMj" +
            "iFXDcTQD2R0R5ohS/FSuXv9drvdzN6t4Hpoten50RcXFQ6wDbEjT/Q4vLb0ApQLMpHWBWcW3P9bn0ESFiISrtCQl4x7f3oHO" +
            "Jv6UEKzKKtiUZIqSF18HUz+XImvBjKRvXNRLweB1+B8+bXJPktnV4xL7/0VErZgtqCHNxQOYWN0Sz8gs/lHTHgF8Inpt2IBj" +
            "BbRzJZ9u5ecG/vvWr985HTlk3rqL2mMu3/FPIL07Hme/RNDneS0t06mcR0xGByEg4bYVNg7PAXfJogdtzaJeUWHxvtTmn9tm" +
            "D9pTgRZVGA4=";

        public const string EnvClassical =
            "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE7iUqaL2vnivnlYBAI5SnKFwPcrMRVwrgJGGQlJeg63sQSEES12eqHPg93Jbx" +
            "q5+78O3MYRrn0RvaQigCegwO/g==";

        public const string EnvWrappedDek = "PO98ec/Lc6OdzhhfodCgFSUBX6s2vXhjZFLXj3rVUog=";

        public const string EnvKekNonce = "QCQkh9ZkdKl7jtPF";

        public const string EnvKekTag = "JneWkDlhze1r/G39J3R45g==";

        public const string EnvDataNonce = "7+VbupI4rsL+plFi";

        public const string EnvDataTag = "yaAmHHpRs8cjbQLAlsnqxQ==";

        public const string EnvEncrypted = "0X+jpmTUpYfQaBI/0iTmmmXY23ro+vY1otZe54FzuNoxRhLA3h1CGE4=";
    }
}
