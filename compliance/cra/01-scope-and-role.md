# 01 Scope and role

Task T5 of [CRA-TASK.md](CRA-TASK.md). This file gives the reasoning for three
questions and leaves each decision to the owner:

1. Is the product a product with digital elements?
2. Is the owner the manufacturer?
3. Which category applies: default, important or critical?

It decides nothing and it is not legal advice. Facts come from
[00-inventory.md](00-inventory.md) and from the files named below. Requirements
are named by article and a short label; the wording of the legal texts is not
reproduced here.

Sources, all read on 2026-12-22 from the Publications Office of the EU:

| Short name | Document | Status |
| --- | --- | --- |
| "the regulation" | Regulation (EU) 2024/2847, CELEX 32024R2847 | Binding |
| "the implementing regulation" | Commission Implementing Regulation (EU) 2025/2392 of 28 November 2025, technical description of the categories in Annexes III and IV, CELEX 32025R2392 | Binding |
| "the guidance" | Commission guidance on the application of the regulation, C/2026/6013, Official Journal C series of 17 November 2026, CELEX 52026XC06013 | Not binding (its point 8); it is the Commission's reading. Only the Court of Justice interprets the regulation with authority. |

## 1. Summary

| Question | Where the reasoning leads | What it depends on | Decision |
| --- | --- | --- | --- |
| 1. Product with digital elements? | Yes as to the kind of product: a software component with a data connection, and no exclusion of Art. 2 found (section 3). | The regulation applies to it only if it is made available on the market, which is question 2. | TODO(owner) |
| 2. Is the owner the manufacturer? | Not on the facts the repository shows today: nothing in it monetises the library, so on those facts it is not placed on the market (section 4). The owner's working assumption of 2026-12-22 is "manufacturer", because paid support is possible. The guidance says optional paid support alone is not enough; a paid edition, or access or maintenance that depends on payment, is. | Facts outside the repository: whether the owner is a natural or a legal person, and whether and how the library is or will be monetised. | TODO(owner) |
| 3. Category? | Default: the core functionality matches no category of Annex III or Annex IV (section 5). | The description of the core functionality in section 5.2. | TODO(owner) |

The answer to question 2 differs from the assumption the rest of this folder is
built on. Section 4.5 says what that means for the other files.

## 2. Facts used

| # | Fact | Evidence |
| --- | --- | --- |
| F1 | The product is one .NET class library, released as the NuGet package `DevOnBike.Heimdall` for `net10.0` and `net11.0`. Nothing else is released. | [00-inventory.md](00-inventory.md), section 1 |
| F2 | It describes itself as a set of security building blocks for use in other projects. | `Sources/Main/Main.csproj` (`Description`); `README.md`, line 5 |
| F3 | Feature groups: authenticated and symmetric encryption, key wrap and key derivation, format-preserving encryption, digest and password hashing, post-quantum and classical signatures and key encapsulation, PDF signing and signature validation, random numbers. | `README.md`, section "Features"; folders under `Sources/Main/` |
| F4 | Licence MIT. | `LICENSE`; `Sources/Main/Main.csproj` (`PackageLicenseExpression`); `gh api repos/DevOnBike/Security` (`license.spdx_id`) |
| F5 | The source code is public. | `gh api repos/DevOnBike/Security` returns `"visibility":"public"` |
| F6 | The package is published under the name `DevOnBike`: package id, author field, nuget.org account and GitHub account. | `Sources/Main/Main.csproj` (`PackageId`, `Authors`); `.github/workflows/publish-nuget.yml` (step "NuGet login (OIDC)", `user`); repository URL |
| F7 | The GitHub account that owns the repository is a personal account, not an organisation. | `gh api repos/DevOnBike/Security` returns `"owner_type":"User"` (`owner.type`) |
| F8 | One account has access to the repository as collaborator, and the release workflow starts only by hand. | `gh api repos/DevOnBike/Security/collaborators` returns one entry; `.github/workflows/publish-nuget.yml` (`workflow_dispatch`) |
| F9 | The git history has two author identities, one with 159 commits and one with 1. | `git shortlog -sn --all` |
| F10 | The repository holds no price, paid edition, support offer, sponsorship or donation link, and no trademark statement. | No `FUNDING` file (`git ls-files`); GitHub reports no funding links and no sponsors listing (`gh api graphql`, `fundingLinks`, `hasSponsorsListing`); a case-insensitive search of the tracked files outside `compliance/` and `.claude/` for `sponsor`, `donat`, `funding`, `commercial`, `pricing`, `consult`, `support contract`, `trademark` returns nothing |
| F11 | The library listens on no port. It makes one kind of outbound request, RFC 3161 time-stamping, only when the caller configures it; certificate chain building may make the operating system fetch data. | [00-inventory.md](00-inventory.md), section 4.1 |
| F12 | The library collects no data about its users and has no service of its own: no server project, no deployment and no account system are tracked. | [00-inventory.md](00-inventory.md), sections 1 and 4 |
| F13 | The library creates key pairs but no certificates, certificate requests, revocation lists or status responses. | Key generators: `Sources/Main/PostQuantumCryptography/*KeysGenerator.cs`, `Sources/Main/Cryptography/MicrosoftHpke.cs`. A search of `Sources/Main` for `CertificateRequest`, `X509V3CertificateGenerator`, `CreateSelfSigned`, `X509CrlGenerator`, `OcspResp` returns nothing |
| F14 | Certificates are supplied by the caller and used for signing, for validation of a signer and as an encryption recipient. | `Sources/Main/PdfSigning/PdfSigningOptions.cs`; `Sources/Main/PdfSigning/AbstractPdfSignatureValidator.cs` (`BuildChain`); `Sources/Main/PostQuantumCryptography/MlKemEnvelopedCms.cs` |
| F15 | The password hashers compute and verify a record. The library stores no password, record, identity or session. | `Sources/Main/Hashing/Abstractions/IPasswordHasher.cs`; [00-inventory.md](00-inventory.md), section 4.3 |
| F16 | Versions 0.0.1 to 11.1.0 are on nuget.org; the first is from June 2025. | [09-support-period.md](09-support-period.md), section 3 |

Not visible in the repository, and therefore not established: who the owner is
in law, any contract, invoice or offer made elsewhere (for example on a web
site), and any income connected with the library.

## 3. Question 1: is this a product with digital elements?

### 3.1 Kind of product

- Art. 3(1) covers software products and includes software components placed
  on the market separately. Art. 3(4) and 3(6) define software and component.
  The package is computer code meant for integration into other software (F1,
  F2), so it is a software component.
- The guidance, points 19 to 21, separates software that is supplied to the
  user and runs on the user's side from software that only runs remotely. The
  package is downloaded and runs inside the consuming application (F1), so it
  is on the product side of that line.
- The guidance, points 22 to 24, treats source code as software too. It adds
  that sharing free and open-source code in a public repository is generally
  not a placing on the market. That is question 2.

### 3.2 Data connection (Art. 2(1))

The scope needs an intended or reasonably foreseeable use that includes a
direct or indirect, logical or physical data connection to a device or network.

- Logical connection (Art. 3(8)): the library is reached through its
  programming interface and reads files and streams (recital 9 names software
  interfaces and files as logical connections).
- Indirect connection (Art. 3(10)): the foreseeable use is inside applications
  that are connected to networks; several inputs come from third parties
  ([00-inventory.md](00-inventory.md), section 5).
- Direct connection: the time-stamping client sends HTTP requests when the
  caller configures it (F11).

The condition is met.

### 3.3 Exclusions of Art. 2

| Paragraph | Label | Applies? | Reason |
| --- | --- | --- | --- |
| Art. 2(2) | Medical devices, in vitro devices, motor vehicle type approval | No | Nothing in the repository places the library under those acts (F2, F3) |
| Art. 2(3) | Certified aviation products | No | Same |
| Art. 2(4) | Marine equipment | No | Same |
| Art. 2(5) | Products covered by sectoral rules, by delegated act | Not checked | Whether a delegated act exists was not checked for this task; none is known to apply to a general library |
| Art. 2(6) | Identical spare parts | No | The library is not a replacement part |
| Art. 2(7) | Exclusively for national security or defence, or for classified information | No | The library is general purpose and public (F2, F5) |

### 3.4 Remote data processing (Art. 3(2))

None. The owner operates no service that the library needs (F12). A
time-stamping authority is a third-party service chosen by the caller, not one
designed by or for the owner (F11). nuget.org and GitHub host the package and
the source; the library does not call them at run time.

### 3.5 Product boundary

- The product is the package `DevOnBike.Heimdall`, one version at a time.
- Not part of it: `Tests/`, `Sources/Benchmark/`, `.claude/` and the CI
  configuration ([00-inventory.md](00-inventory.md), sections 1 and 7).
- One package carries two builds (`net10.0`, `net11.0`) with different
  dependency sets ([00-inventory.md](00-inventory.md), section 3). The
  guidance, point 14, treats variants with different components as distinct
  products. This file treats the package as one product, because both builds
  ship together in one file under one version. TODO(owner): confirm.

### 3.6 Where this leads

The library is a software product with digital elements as to its kind, and no
exclusion was found. The regulation applies to it only when it is made
available on the market (Art. 2(1), Art. 3(22)), which means supplied in the
course of a commercial activity. Question 2 covers that.

## 4. Question 2: is the owner the manufacturer?

### 4.1 What the role needs

Art. 3(13) needs two things: the person develops the product (or has it
developed), and markets it under its own name or trademark. Payment is not
needed for the role. "Marketing" ties to Art. 3(21) and 3(22): supply for
distribution or use on the Union market in the course of a commercial activity.

### 4.2 Develops it and publishes it under its own name

Met. The owner develops the library, controls the repository and is the only
one who can release (F6, F8, F9). The guidance, point 49, places free and
open-source software under the responsibility of the person who publishes it
and controls development, releases and distribution. That is the owner.

### 4.3 In the course of a commercial activity

This is the open point. The regulation gives signs of commercial supply in
recital 15 and limits them for free and open-source software in recital 18.
The library is free and open-source software in the sense of Art. 3(48): the
licence grants the full set of rights and the source is public (F4, F5; the
guidance, points 44 to 46, asks for both).

| Sign | Source | Fact in the repository |
| --- | --- | --- |
| A price for the software | Recital 15; guidance 3.2.1 | None. Free download, MIT (F4, F10) |
| A paid edition with benefits such as assistance | Guidance, point 57, examples 17 and 30 | None (F10) |
| The software is a channel to monetise other services | Recital 15; guidance 3.2.2 | None. The library has no service behind it (F12) |
| Personal data required as a condition of use | Recital 15; guidance 3.2.2 | None. The library collects no data (F12) |
| A price for technical support above cost recovery | Recital 15; guidance 3.2.3 | No support offer in the repository (F10). The owner said on 2026-12-22 that paid support is possible |
| Donations above costs, or donations that work as a price | Recital 15; guidance 3.2.4 | No donation link or sponsors listing (F10) |
| A component for integration by other manufacturers, monetised by its original manufacturer | Recital 18; guidance 3.2.7 | The library is such a component (F2); it is not monetised in the repository (F10) |
| Regular releases | Recital 18 says this alone is no sign | Versions 0.0.1 to 11.1.0 since June 2025 (F16) |
| Hosting on a package manager or a collaboration platform | Recital 20 says this alone is not making available | nuget.org and GitHub (F1, F5) |

### 4.4 Three cases

**Case A: the facts the repository shows today (no monetisation).**
The supply is not in the course of a commercial activity, so the library is
not placed on the market and there is no manufacturer.

- If the owner is a natural person, the regulation gives the owner no role and
  no obligations for the library (guidance, point 53 and example 34, which
  describes an individual who maintains a library on a public package
  repository). F7 points to a personal account, but an account type is not
  proof of legal status.
- If the owner is a legal person, the open-source software steward role must
  be checked (Art. 3(14), Art. 24; guidance 3.3). It needs a legal person
  whose purpose is sustained support of free and open-source software that is
  intended for commercial activities.

**Case B: the owner adds optional paid support or consultancy, while the
package, its source and its fixes stay free for everybody.**
Uncertain.

- Recital 15 lists a price for technical support, where it does more than
  recover costs, among the signs of commercial supply.
- The guidance, points 55 and 56, reads this narrowly: services offered
  around freely available software do not, as such, place the software on the
  market. What decides is whether access to the software, including its
  maintenance, depends on payment. Point 58 adds that a natural person who
  charges for assistance to cover costs, reasonable living expenses included,
  is not placing the software on the market on that basis alone.
- The guidance is not binding. On the guidance, case B stays case A. On a
  strict reading of recital 15, the owner becomes the manufacturer.

**Case C: the owner offers a paid edition, or makes access to versions, fixes
or maintenance depend on payment.**
The monetised offer is placed on the market and the owner is its manufacturer
(guidance, point 57, examples 17 and 30). A free version that stays available
next to it is a separate matter (guidance, points 52 and 53).

### 4.5 Working assumption and what it means

On 2026-12-22 the owner said to assume the manufacturer role, because the
project could earn money through support. This folder is written on that
assumption. It is the cautious choice: every document a manufacturer needs is
prepared. It is not what the repository facts show today (case A), and paid
support alone may not change that (case B).

If the owner is not a manufacturer:

- The vulnerability handling process, the SBOM, the provenance and the other
  evidence remain useful but are voluntary. No file may present them as
  required of this product.
- The notification duty of Art. 14 does not bind the owner.
  [08-reporting-procedure.md](08-reporting-procedure.md), section 1, says the
  procedure is already needed; that sentence holds only if the owner is a
  manufacturer. Voluntary reporting under Art. 15 is open to anybody.
- An EU declaration of conformity and the CE marking are acts of a
  manufacturer for a product placed on the market. Recital 19 says stewards
  may not affix the CE marking. TODO(owner): before task T8 produces
  `06-eu-declaration-of-conformity.DRAFT.md`, decide whether a declaration
  makes sense for a product that is not placed on the market; this needs legal
  advice.
- Users who integrate the library into their own products are the
  manufacturers of those products and must exercise due diligence on the
  component (Art. 13(5)). The guidance, point 87, says a maintainer of a
  component that is not placed on the market owes those integrators nothing
  under the regulation.

### 4.6 Other roles

| Role | Applies? | Reason |
| --- | --- | --- |
| Authorised representative, Art. 3(15) | No | Nobody holds a mandate from another manufacturer |
| Importer, Art. 3(16) | No | The owner does not place another person's product on the market |
| Distributor, Art. 3(17) | No | Same |
| Deemed manufacturer after a substantial modification, Art. 21 and 22 | No | The owner modifies only the owner's own product |
| Contributor to software under another person's responsibility, recital 18 | No | The library is under the owner's responsibility (4.2) |
| nuget.org and GitHub | Hosts | Recital 20; they are not the manufacturer of the library |

### 4.7 Timing, if the owner is the manufacturer

- The regulation applies from 11 December 2027; Art. 14 applies from
  11 September 2026 (Art. 71(2)).
- A product placed on the market before 11 December 2027 comes under the
  requirements only after a substantial modification from that date on
  (Art. 69(2)). Art. 14 applies to such products all the same (Art. 69(3)).
- The guidance, points 13 to 15, treats a version of standalone software as
  placed on the market when it is first offered, and a later version as newly
  placed only when it is a substantial modification (Art. 3(30); guidance 4.3).
- A version is placed on the market only if it is supplied in the course of a
  commercial activity. If monetisation starts later, the role starts then and
  not for earlier versions; the guidance, point 84, says so for a steward that
  turns manufacturer. Versions 0.0.1 to 11.1.0 were published without any
  monetisation visible in the repository (F10, F16).

### 4.8 Where this leads

The first half of the definition is met: the owner develops the library and
publishes it under the owner's name. The second half, commercial supply, is
not shown by the repository. Whether the owner is the manufacturer therefore
depends on facts and plans that only the owner knows.

## 5. Question 3: which category applies?

This question matters only for a manufacturer. It selects the conformity
assessment procedure of Art. 32.

### 5.1 The rule

- A product is "important" when it has the core functionality of a category in
  Annex III (Art. 7(1)), and "critical" when it has the core functionality of
  a category in Annex IV (Art. 8(1)). Every other product is in what the
  guidance, point 137, calls the default category.
- The implementing regulation gives the technical description of each
  category.
- The guidance, points 139 to 144, describes core functionality as the main
  features without which the product could not meet its intended purpose.
  Being able to perform a function of a listed category is not enough (point
  141), and a product has one core functionality (point 144).
- Integration of a listed product into another product does not by itself make
  that other product important (Art. 7(1), second sentence).

### 5.2 Core functionality of this product

A library of cryptographic and security building blocks that other software
calls through a programming interface (F2). It has no user interface, no
process of its own, no storage and no service. No single feature group is the
purpose of the whole; F3 lists the groups.

### 5.3 Comparison with the categories

"Hardware" means the category describes a physical product; the library is
software only (F1).

| Category | Result | Reason |
| --- | --- | --- |
| III, class I, 1: identity management, privileged access management, authentication software | No; closest candidate | See 5.4 |
| III, class I, 2: browsers | No | Renders no web content |
| III, class I, 3: password managers | No | See 5.4 |
| III, class I, 4: anti-malware software | No | Does not search for malicious software |
| III, class I, 5: VPN function | No | Builds no network tunnel (F11) |
| III, class I, 6: network management systems | No | Manages no network elements |
| III, class I, 7: SIEM systems | No | Collects and correlates no security events |
| III, class I, 8: boot managers | No | Takes no part in system start-up |
| III, class I, 9: public key infrastructure and certificate issuance software | No; second candidate | See 5.4 |
| III, class I, 10: network interfaces | No | Hardware, or a virtual interface at the data link layer |
| III, class I, 11: operating systems | No | Controls no hardware and no execution of software |
| III, class I, 12: routers, modems, switches | No | Hardware or network forwarding |
| III, class I, 13 to 15: microprocessors, microcontrollers, ASIC and FPGA with security functions | No | Hardware |
| III, class I, 16 and 17: smart home assistants and security products | No | Not a consumer device |
| III, class I, 18: connected toys | No | Same |
| III, class I, 19: personal wearables | No | Same |
| III, class II, 1: hypervisors and container runtimes | No | Runs no virtual machine or container |
| III, class II, 2: firewalls, intrusion detection and prevention | No | Monitors and filters no traffic |
| III, class II, 3 and 4: tamper-resistant microprocessors and microcontrollers | No | Hardware |
| IV, 1: hardware devices with security boxes | No | Hardware |
| IV, 2: smart meter gateways and other devices for advanced security purposes, including secure cryptoprocessing | No | The description is of devices; the library is software that runs on general hardware |
| IV, 3: smartcards and similar devices, secure elements | No | Hardware |

### 5.4 The three close categories

**Class I, point 1 (identity management and authentication software).** The
implementing regulation describes products that provide mechanisms for
authentication or authorisation, and names authentication software among the
examples. The library hashes a password and verifies a password against a
stored record (F15). An authentication system uses that step, but the library
holds no identity, no account, no session and takes no access decision.
Password hashing is one feature group of several (F3). The core functionality
is a different one.

**Class I, point 3 (password managers).** The description is of products that
store passwords. The library stores nothing, and a password hash is not a
stored password (F15).

**Class I, point 9 (public key infrastructure and certificate issuance
software).** The description is of products used as part of a public key
infrastructure that manage certificates through their life cycle, or manage
the keys that belong to such certificates. The library uses a public key
infrastructure: it signs with a certificate the caller supplies, checks a
signer's chain through the operating system and encrypts to a recipient
certificate (F14). It creates key pairs, but as raw keys with no certificate,
and it stores, escrows, rotates or revokes nothing (F13). It issues no
certificate (F13). It manages neither certificates nor their keys.

### 5.5 Where this leads

The core functionality matches no category of Annex III or Annex IV. The
library is in the default category. A manufacturer of a default product may
use any procedure of Art. 32(1), including the internal control procedure
(module A, Annex VIII).

### 5.6 If the category were decided differently

Art. 32(5) lets the manufacturer of free and open-source software in an
Annex III category use the procedures of Art. 32(1), on condition that the
technical documentation is public when the product is placed on the market
(guidance, points 137 and 148). The library is free and open-source software
(4.3), and this folder is in the public repository. A class I or class II
decision would therefore not force a third-party assessment, as long as the
technical documentation stays public. Art. 32(5) does not cover Annex IV.

### 5.7 What would change the result

- A feature that becomes the main purpose and matches a category, for example
  certificate issuance, a key management service, or storage of credentials or
  identities.
- Offering parts of the library as separate products. The guidance, point 145,
  classifies each separately offered module by its own core functionality.
- A delegated act that changes Annex III or Annex IV (Art. 7(3), Art. 8(2)).

## 6. What the decision changes in this folder

| If the owner decides | Then |
| --- | --- |
| Manufacturer (case C, or case B on the strict reading) | The files of this folder apply as written: Art. 13 and 14, Annex I, Annex II, Annex VII, the declaration of Art. 28 and a procedure of Art. 32(1). The requirements of Annex I apply to versions placed on the market from 11 December 2027, or substantially modified from then; Art. 14 applies now. |
| Not placed on the market, owner is a natural person (case A) | No obligation under the regulation. The folder is a voluntary record. Tasks T7 to T9 must say so and must not present a status as a legal duty. The declaration draft of T8 needs the decision in 4.5 first. |
| Not placed on the market, owner is a legal person that meets Art. 3(14) | Art. 24 applies: a documented cybersecurity policy, cooperation with market surveillance authorities, and parts of Art. 14 as far as the steward takes part in development. `07-vulnerability-handling.md` is a starting point for that policy. |

## 7. Decisions and questions for the owner

1. TODO(owner): Is the owner a natural person or a legal person? If a natural
   person, is the library part of a registered business activity?
2. TODO(owner): Is there income connected with the library today (a price, a
   paid edition, paid support, donations, sponsorship)? If none, is any
   planned, from what date and in what form: services offered next to a free
   package, or access to versions, fixes or maintenance that depends on
   payment?
3. TODO(owner): Decide question 1: is the library a product with digital
   elements within the scope of the regulation? (Section 3.)
4. TODO(owner): Decide question 2: is the owner the manufacturer, a steward,
   or outside the roles of the regulation? (Section 4.) For case B, take legal
   advice: recital 15 and the guidance point in different directions and the
   guidance is not binding.
5. TODO(owner): Decide question 3: confirm the default category, with the
   description of the core functionality in section 5.2. (Section 5.)
6. TODO(owner): If the answer to 4 is "not the manufacturer", decide whether
   this folder continues as a voluntary record and whether task T8 writes the
   declaration draft at all. (Section 4.5.)
7. TODO(owner): Confirm that the two target framework builds in one package
   are one product. (Section 3.5.)
8. TODO(owner): If the owner is the manufacturer: is the owner a
   microenterprise or small enterprise (Art. 3(19))? It decides whether the
   simplified technical documentation of Art. 33(5) is available. The same
   question is open in [08-reporting-procedure.md](08-reporting-procedure.md),
   section 3.

## 8. Limits of this file

- It is a reading of the texts in the table at the top, not legal advice.
- It uses only facts visible in the repository and in the GitHub settings.
  Contracts, invoices, a web site or any offer outside the repository were not
  checked.
- Not checked: national law; delegated acts under Art. 2(5), Art. 7(3) and
  Art. 8; the Commission's frequently asked questions of 3 December 2025 that
  the guidance mentions in point 5; any text published after 2026-12-22.
- The guidance was read in sections 2, 3, 4.3 and 6. Its sections 5, 7, 8 and
  9 were not read for this task.
