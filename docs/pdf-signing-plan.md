# Plan: komponent podpisywania PDF (PAdES-B-B) w Heimdall

Cel: osobny komponent, który przyjmuje PDF (ścieżka, Stream lub byte[]) i zwraca podpisany PDF. Bez zależności od QuestPDF.

## Zakres v1
- Niewidoczny podpis PAdES-B-B, SHA-256, aktualizacja przyrostowa pliku.
- Tylko nieszyfrowane PDF-y z klasycznym xref (tak wygląda wyjście QuestPDF/Skia, do potwierdzenia testem).
- Poza v1: widoczne pole, PDF/UA, strumienie xref i obiektów, istniejące AcroForm, znacznik czasu, LTV.

## Krok 0: potwierdzenie założeń
- Wygenerować próbne PDF-y z QuestPDF (zwykły, PDF/A, zlinearyzowany) i obejrzeć `xref`, `trailer`, `/Root`, `/Pages`.
- Sprawdzić, czy strony i katalog to zwykłe słowniki (nie w strumieniach obiektów).

## Krok 1: abstrakcje (konwencja repo: interfejs najpierw)
- Folder `Sources/Main/PdfSigning/` z `Abstractions/IPdfSigner`.
- Metody: `Sign(Stream, Stream, options)`, `Sign(string, string, options)`, `Sign(byte[], options)` plus async.
- `PdfSigningOptions`: certyfikat z kluczem, łańcuch, Reason, Location, ContactInfo, SigningTime, rozmiar miejsca na podpis (domyślnie ok. 16 KB).

## Krok 2: wspólna logika PDF w `AbstractPdfSigner`
- Parser końcówki pliku: `startxref`, klasyczny xref, trailer (`/Size`, `/Root`, `/Info`, `/ID`).
- Odczyt obiektu katalogu i pierwszej strony jako zwykłych słowników.
- Dopisanie: słownik `/Sig` z `/ByteRange` (stała szerokość) i `/Contents` (zarezerwowane zera), widget pola, `/AcroForm`, nowa sekcja xref z `/Prev`.
- Hash liczony strumieniowo z dwóch zakresów, wpisanie podpisu w `/Contents` (wyjście przewijalne, inaczej bufor w pamięci).
- Zapis do pliku tymczasowego i podmiana, żeby oryginał nie ucierpiał.

## Krok 3: implementacje CMS (tylko odłączony podpis)
- `MicrosoftPdfSigner` na `SignedCms` + atrybut `signingCertificateV2`.
- `BouncyCastlePdfSigner` na `CmsSignedDataGenerator`.
- Klucz z `X509Certificate2` przez `GetRSAPrivateKey` / `GetECDsaPrivateKey`, bufory w `SafeByteArray`.

## Krok 4: jasne błędy
- `NotSupportedException` dla: szyfrowanego PDF-a, strumienia xref/obiektów, istniejącego AcroForm z polami.

## Krok 5: testy
- Minimalny ręcznie złożony PDF oraz PDF z QuestPDF jako dane testowe.
- Sprawdzenie, że `ByteRange` obejmuje cały plik poza `/Contents`, a CMS przechodzi `SignedCms.CheckSignature`.
- `Implementations_Compare_ShouldWork`: oba podpisywacze dają ważny podpis na tym samym wejściu.
- Ręczna weryfikacja zewnętrzna: `pdfsig`, Adobe Reader, walidator UE DSS.

## Krok 6: dokumentacja
- Dopisać sekcję w `AGENTS.md` (layout, ograniczenia v1, zasada "podpis zawsze ostatni").
- Udokumentować: linearyzacja traci "fast web view" po podpisie.

## Pytania do rozstrzygnięcia jutro
- Czy v1 ma być tylko niewidoczny podpis.
- Nazwa namespace i folderu (`PdfSigning`?).
- Czy dodać opcję podpisu w miejscu (nadpisanie pliku).
