# 06 EU declaration of conformity: DRAFT TEMPLATE, NOT ISSUED

> **DRAFT. NOT SIGNED. NOT A DECLARATION.**
>
> This file is an empty template with the structure of Annex V of Regulation
> (EU) 2024/2847. Nobody has declared anything with it. It states nothing about
> whether the product meets the regulation. Do not publish it, link to it or
> hand it to a customer as a declaration.

Task T8 of [CRA-TASK.md](CRA-TASK.md).

## Why it is only a template

- The owner decided on 2026-12-22 that the publisher is not treated as the
  manufacturer today and that the declaration stays an unsigned template
  ([01-scope-and-role.md](01-scope-and-role.md), sections 4.9 and 7).
- A declaration states that the essential requirements of Annex I were shown
  to be met (Art. 28(1)), and the person who signs takes responsibility for
  that (Art. 28(4)). [03-annex-I-mapping.md](03-annex-I-mapping.md) shows 17
  requirements "partly met" and 1 "not met".

## What must be true before anyone fills it in

1. The owner decides that the owner's business acts as the manufacturer
   ([01-scope-and-role.md](01-scope-and-role.md), section 7). The publisher
   is a sole proprietorship, a natural person who does business (owner's
   statement of 2026-12-22, not verified); the manufacturer role is open to a
   natural person (Art. 3(13)).
2. Every row of [03-annex-I-mapping.md](03-annex-I-mapping.md) is "met", or
   "not applicable" with a justification in the technical documentation
   (Art. 13(4)).
3. The technical documentation is complete
   ([04-technical-documentation.md](04-technical-documentation.md) has no
   "Missing" or "in part" item).
4. The conformity assessment procedure is carried out. For the default
   category the owner accepted, that is internal control (Art. 32(1),
   Annex VIII, Part I).
5. The fields of the template that say "to be filled at issue" have values.
6. A lawyer has read the final text. No lawyer has read this template.

A declaration is made for one version of the product. Each later version that
is placed on the market needs the declaration to be checked and updated
(Art. 28(2)).

## Template

The numbers are the items of Annex V. Text in square brackets is a
placeholder.

**EU declaration of conformity** [number, if the publisher numbers its
declarations: to be filled at issue]

| # | Item of Annex V (short label) | Content |
| --- | --- | --- |
| 1 | Name, type and unique identification of the product | `DevOnBike.Heimdall`, software library for .NET (NuGet package), version [version: to be filled at issue], package file SHA-256 [value from `SHA256SUMS.txt` of the release: to be filled at issue]. Source of the fixed parts: [05-user-information.md](05-user-information.md), item 3 |
| 2 | Name and address of the manufacturer or its authorised representative | [Name as given by the owner on 2026-12-22, not verified: `Sharp IT, Maciej Rychter`, a sole proprietorship. Address as given: `Warsaw, Poland`, which is a city only. Full postal address: to be filled at issue. To be checked again at issue] |
| 3 | Statement that the declaration is issued under the sole responsibility of the provider | [NOT MADE. To be written at issue.] |
| 4 | Object of the declaration (identification that allows traceability) | NuGet package `DevOnBike.Heimdall` [version], built from commit [commit of the release tag] of `https://github.com/DevOnBike/Security`, with the build provenance [file name of the provenance asset]. How to check these: [evidence/README.md](evidence/README.md), section 4 |
| 5 | Statement that the object is in conformity with the relevant Union harmonisation legislation | [NOT MADE. This item will name Regulation (EU) 2024/2847. It may be written only when the conditions of the section above are met.] |
| 6 | Harmonised standards, common specifications or cybersecurity certification used | [None applied today: [04-technical-documentation.md](04-technical-documentation.md), section 2, item 5, which also says what was read on 2026-12-22 about published references of harmonised standards. To be checked again at issue] |
| 7 | Notified body, procedure and certificate, where applicable | [Not applicable for internal control (Art. 32(1)). To be confirmed at issue if the category is still "default"] |
| 8 | Additional information | [Support period: the 11.x line until December 2031; the 10.x and 0.0.x lines are not supported (owner's decision of 2026-12-22, [09-support-period.md](09-support-period.md)). To be checked again at issue. Other: to be filled at issue] |

Signed for and on behalf of: [NOT SIGNED]

Place and date of issue: [NOT ISSUED]

Name, function, signature: [NOT SIGNED. Function of the person who may sign:
the owner of the business (owner's decision of 2026-12-22; a role, no name
is recorded here). The name is written at issue]

## Related items that this template does not cover

- The simplified declaration of Annex VI (Art. 13(20)) and the internet
  address of the full declaration ([05-user-information.md](05-user-information.md),
  item 6): not prepared.
- The CE marking (Art. 30): not prepared, and not used.
- Language: English only (owner's decision of 2026-12-22). Art. 28(2) asks
  for the languages that the Member State of the market requires; which
  languages those are was not determined, and an authority can ask for its
  own. No translation is prepared.
