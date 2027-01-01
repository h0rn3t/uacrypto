# Сертифікати для тестів

Незмінені публічні сертифікати ЦСК із пакета ЦЗО
[CACertificates.p7b](https://czo.gov.ua/download/certificates/CACertificates.p7b), завантаженого
2026-11-03 (SHA-256 пакета `efc6a4ecf5ca10dd099335fbf2c1173d597110b4eb431cb89652e7b7369029c4`).
`nbu-root-*.der` і `vchasno-*.der`, `dksu-ocsp-be.der` — ті самі сертифікати, що лежать у тестових
даних крейтів `structured-dstu4145` і `structured-pkix` 0.20.2.

| Файл | Що це | Видавець |
|---|---|---|
| `nbu-root-gost.der` | кореневий сертифікат ЗЦ НБУ, підпис ДСТУ 4145 + ГОСТ 34.311, крива m=431 явними параметрами | він сам |
| `nbu-root-kupyna.der` | кореневий сертифікат ЗЦ НБУ, підпис ДСТУ 4145 + Купина-256 | він сам |
| `czo-2020.der` | ЦЗО, UA-43220851-2020 | — |
| `vchasno-gost.der` | КНЕДП «Вчасно Сервіс», підпис ГОСТ 34.311 | `czo-2020.der` |
| `czo-2601.der` | ЦЗО, UA-43220851-2601 | — |
| `vchasno-kupyna.der` | КНЕДП «Вчасно Сервіс», підпис ДСТУ 4145 + Купина-256 | `czo-2601.der` |
| `dksu-ca.der` | АЦСК ДКСУ | — |
| `dksu-ocsp-be.der` | OCSP-сервер АЦСК ДКСУ, ключ з OID `dstu4145be` | `dksu-ca.der` |
| `monobank-ca.der` | КНЕДП monobank \| Universal Bank | — |
| `monobank-cmp-kupyna512.der` | CMP-сервер КНЕДП monobank, підпис ДСТУ 4145 + Купина-512 | `monobank-ca.der` |
| `ukrgasbank-tsp.der` | TSP-сервер КНЕДП АБ «УКРГАЗБАНК», серійний номер `2D8136B9…58000000`; ЄДРПОУ `23697280` у `subjectDirectoryAttributes` | ЗЦ НБУ, UA-00032106-2019 |
| `czo-test-oldpass.der` | приклад ЦЗО [38-1640](https://czo.gov.ua/trancertexamples): особа без РНОКПП, паспорт `СТ123456` транслітеровано як `ST123456` у `subjectDirectoryAttributes` і `TINUA-ST123456` у `serialNumber`; завантажено 2026-11-30 з Base64 у DER, SHA-256 `62e7efae…a8f41652` | тестовий ЦСК ЦЗО, UA-43395033-2101 |

Позначки часу (RFC 3161), отримані 2026-11-04 від публічних TSA на запит із гешем рядка
`uacrypto test`; у файлі — сам токен, CMS SignedData з TSTInfo:

| Файл | TSA | Геш і підпис |
|---|---|---|
| `tsa-tax-gost.p7s` | http://ca.tax.gov.ua/services/tsp/ | ГОСТ 34.311, `dstu4145le` |
| `tsa-privatbank-gost.p7s` | http://acsk.privatbank.ua/services/tsp/ | ГОСТ 34.311, `dstu4145le` |
| `tsa-diia-kupyna.p7s` | http://ca.diia.gov.ua/services/tsp/ | Купина-256, ДСТУ 4145 + Купина-256 |
| `tsa-diia-kupyna-ber.p7s` | `tsa-diia-kupyna.p7s` у BER (див. нижче) | Купина-256, ДСТУ 4145 + Купина-256 |

Файли `*-ber.p7s` зроблено 2026-11-04 класами ASN.1 Bouncy Castle 1.86 (`BERSequence`, `BERTaggedObject`,
`BERSet`, `BEROctetString`) з DER-файлів поруч, як їх пишуть потокові засоби: ContentInfo, SignedData,
EncapsulatedContentInfo і набір сертифікатів мають невизначену довжину, eContent — складений OCTET STRING
шматками по 4 байти (`czo-test-…`) і по 40 байтів (`tsa-diia-…`). SignerInfo, а з ним підписані атрибути,
значення підпису й вкладені позначки часу й відповіді OCSP, лишилися байт у байт такими, як були.

Тестові приклади кваліфікованого підпису ЦЗО ([czo.gov.ua/testexamples](https://czo.gov.ua/testexamples),
наказ Мінцифри № Н 191), завантажені 2026-11-04 без змін: файл «Test\r\n», підписаний разом із даними
(enveloped) на тестовому ЦСК «Адміністратор ІТС ЦЗО (CA TEST)». Сертифікати TSA й OCSP-серверів
тестового ЦСК узято з файлів «з повними даними ЦСК»: у звичайних CAdES-T і CAdES-X Long їх немає.

| Файл | Категорія ЦЗО | Геш і підпис |
|---|---|---|
| `czo-test-t-kupyna.p7s` | CAdES-T | Купина-256, ДСТУ 4145 |
| `czo-test-c-gost.p7s` | CAdES-C | ГОСТ 34.311, ДСТУ 4145 |
| `czo-test-xlong-kupyna.p7s` | CAdES-X Long (повні дані для перевірки) | Купина-256, ДСТУ 4145 |
| `czo-test-xlong-gost.p7s` | CAdES-X Long (повні дані для перевірки) | ГОСТ 34.311, ДСТУ 4145 |
| `czo-test-xlong-full-kupyna.p7s` | CAdES-X Long (повні дані ЦСК для перевірки) | Купина-256, ДСТУ 4145 |
| `czo-test-xlong-full-gost.p7s` | CAdES-X Long (повні дані ЦСК для перевірки) | ГОСТ 34.311, ДСТУ 4145 |
| `czo-test-xlong-full-gost-ber.p7s` | `czo-test-xlong-full-gost.p7s` у BER (див. нижче) | ГОСТ 34.311, ДСТУ 4145 |
| `czo-test-asics-bes-gost.asics` | ASiC-S, CAdES-BES (контейнер `DSTU/CAdES-BES` ЦЗО, 2026-11-06) | ГОСТ 34.311, ДСТУ 4145 |
| `czo-test-asice-t-kupyna.asice` | ASiC-E, CAdES-T (`DSTU-7564/CAdES-T`, 2026-11-06) | Купина-256, ДСТУ 4145 |
| `czo-test-asice-xlong-gost.asice` | ASiC-E, CAdES-X Long (`DSTU/CAdES-X_Long`, 2026-11-06) | ГОСТ 34.311, ДСТУ 4145 |
| `czo-test-asics-xades-gost.asics` | ASiC-S, XAdES-B-B (`DSTU/XAdES-B-B`, 2026-11-06) | ГОСТ 34.311, ДСТУ 4145 |
| `czo-test-asice-xades-bt-kupyna.asice` | ASiC-E, XAdES-B-T (`DSTU-7564/XAdES-B-T`, 2026-11-06) | Купина-256, ДСТУ 4145 |
| `czo-test-xades-bb-gost.xml` | XAdES-B-B, вбудований підпис (`XAdES/DSTU/enveloped/XAdES-B-B/test.xml`, 2026-11-06) | ГОСТ 34.311, ДСТУ 4145 |
| `czo-test-xades-bt-kupyna-detached.xml` | XAdES-B-T, відокремлений підпис файла `Test.xml` (`XAdES/DSTU-7564/detached/XAdES-B-T/sign.xml`, 2026-11-06) | Купина-256, ДСТУ 4145 |
| `czo-test-xades-data.xml` | той файл `Test.xml` (`…/detached/XAdES-B-T/test.xml`) | — |
| `czo-test-xades-blt-gost.xml` | XAdES-B-LT, вбудований підпис (`XAdES/DSTU/enveloped/XAdES-B-LT/test.xml`, 2026-11-06) | ГОСТ 34.311, ДСТУ 4145 |
| `czo-test-xades-blta-kupyna.xml` | XAdES-B-LTA, вбудований підпис (`XAdES/DSTU-7564/enveloped/XAdES-B-LTA/test.xml`, 2026-11-06) | Купина-256, ДСТУ 4145 |
| `czo-test-pades-bb-gost.pdf` | PAdES-B-B, файл `Test.pdf` (`PAdES/DSTU/PAdES-B-B/Test.pdf`, 2026-11-07) | ГОСТ 34.311, ДСТУ 4145 |
| `czo-test-pades-bb-kupyna.pdf` | PAdES-B-B (`PAdES/DSTU-7564/PAdES-B-B/Test.pdf`, 2026-11-07) | Купина-256, ДСТУ 4145 |
| `czo-test-pades-bt-gost.pdf` | PAdES-B-T (`PAdES/DSTU/PAdES-B-T/Test.pdf`, 2026-11-07) | ГОСТ 34.311, ДСТУ 4145 |
| `czo-test-pades-bt-kupyna.pdf` | PAdES-B-T (`PAdES/DSTU-7564/PAdES-B-T/Test.pdf`, 2026-11-07) | Купина-256, ДСТУ 4145 |
| `czo-test-pades-blt-gost.pdf` | PAdES-B-LT, з DSS (`PAdES/DSTU/PAdES-B-LT/Test.pdf`, 2026-11-07) | ГОСТ 34.311, ДСТУ 4145 |
| `czo-test-pades-blta-kupyna.pdf` | PAdES-B-LTA, з DSS і позначкою часу документа (`PAdES/DSTU-7564/PAdES-B-LTA/Test.pdf`, 2026-11-07) | Купина-256, ДСТУ 4145 |
| `cairo-xref-stream.pdf` | непідписаний `Test.pdf` ЦЗО (перші 28879 байтів зразків PAdES), перезаписаний `pdftocairo -pdf` (poppler 26.10.0, cairo 1.18.6, 2026-11-08): лише потік перехресних посилань, каталог, дерево сторінок і `/Info` — у потоці об'єктів | — |
| `czo-test-tsa.der` | сертифікат «TSP-сервер Адміністратора ІТС ЦЗО (CA TEST)» | — |
| `czo-test-ocsp-ca.der` | сертифікат «OCSP-сервер Адміністратора ІТС ЦЗО (CA TEST)» | — |
| `czo-test-ocsp-root.der` | сертифікат «OCSP-сервер Центрального засвідчувального органу (ROOT TEST)» | — |

Зразки PAdES завантажено з `https://czo.gov.ua/download/test_sign/PAdES/<DSTU|DSTU-7564>/<категорія>/Test.pdf`.
Перші 28879 байтів кожного — той самий непідписаний `Test.pdf` (Microsoft Word 2019, гібридна таблиця
перехресних посилань); ІІТ дописує підпис, DSS і позначку часу документа інкрементними оновленнями
з класичними таблицями. Тести беруть з них `Test.pdf` для `SignPAdES`.

Відповіді OCSP, отримані 2026-11-04 на запити з CertID на Купині-256 і nonce `uacrypto-test-nonce`;
у файлі — увесь OCSPResponse:

| Файл | Відповідач | Сертифікат (видавець, серійний номер) | Статус |
|---|---|---|---|
| `ocsp-czo-good.der` | http://czo.gov.ua/services/ocsp/ | `czo-2601.der`, `572B26CB…E7010000` («Вчасно», `vchasno-kupyna.der`) | good |
| `ocsp-czo-revoked.der` | http://czo.gov.ua/services/ocsp/ | `czo-2020.der`, `05E19E2C…06010000` з CRL ЦЗО-2020 | revoked 2021-10-07 15:56:54 UTC, superseded |
| `ocsp-monobank-good.der` | http://ca.monobank.ua/services/ocsp/dstu/ | `monobank-ca.der`, `107D4BC9…48F70463` (`monobank-cmp-kupyna512.der`) | good |

Відповідь CMP-сервера, отримана 2026-12-31, у файлі — все тіло відповіді HTTP (CMS data: слова 13 і 1, далі SignedData):

| Файл | Сервер | Про що |
|---|---|---|
| `cmp-ukrgasbank.der` | http://qca.ukrgasbank.com/cmp | сертифікати за SKI `ukrgasbank-tsp.der`: він сам і 2 інші; SHA-256 `139784f7…2a9b65f7` |

Байти запиту в `cmp_test.go` — ті, що бібліотека ІІТ (`EUGetCertificatesByKeyInfo`) надіслала локальному серверу для
`iit-123456.pfx` 2026-12-31. Тоді ж з неї знято маніфест доданого підпису ASiC-E (`EUCtxASiCAppendSign`), запис
одержувача конверта за ідентифікатором ключа й OID кодів власника 1–7 (`EUParseCertificateEx`).

Ключові файли:

| Файл | Що це | Звідки |
|---|---|---|
| `iit-123456.pfx` | PKCS#12 від ІІТ, пароль `123456`: два ключі (криві m=257 і m=431, явні параметри), MAC на ГОСТ 34.311 | cryptonite, `src/storageUtest/resources/pkcs12_by_iit(123456).pfx` |
| `jkurwa-store-a040.dat` | EncryptedPrivateKeyInfo (PBES2, ГОСТ 28147 CFB), пароль `password` | jkurwa 1.22.9, `test/data/STORE_A040.dat` |
| `jkurwa-key40a0.der` | розшифрований `jkurwa-store-a040.dat`: PKCS#8 у записі ІІТ (`d` little-endian) | jkurwa, `test/data/Key40A0.pem`, розкодований з PEM |
| `jkurwa-self-signed-enc-40a0.cer` | сертифікат ключа `jkurwa-key40a0.der`; AKI, який `crypto/x509` відхиляє | jkurwa, `test/data/SELF_SIGNED_ENC_40A0.cer` |
| `jkurwa-key6929.der` | ключ відправника конверта `jkurwa-enc-message.p7`: PKCS#8 у записі ІІТ (`d` little-endian) | jkurwa, `test/data/Key6929.cer` |
| `jkurwa-self-signed-enc-6929.cer` | сертифікат ключа `jkurwa-key6929.der`; AKI, який `crypto/x509` відхиляє | jkurwa, `test/data/SELF_SIGNED_ENC_6929.cer` |
| `jkurwa-key6-40a0.dat` | Key-6.dat у старому сховищі ІІТ (`1.3.6.1.4.1.19398.1.1.1.2`) з ключем `jkurwa-key40a0.der`, пароль `password`; контрольне значення — 4 нульові байти (jkurwa його не перевіряє) | 2026-11-07: ASN.1 `StoreIIT` з jkurwa 1.22.9 (`lib/spec/keystore.js`), ключ `dumb_kdf(пароль, 10000)` і ГОСТ 28147 ECB з gost89 0.1.12; jkurwa `Priv.from_protected` розшифровує його в той самий ключ |
| `jkurwa-key6-iit-123456.dat` | те саме сховище з першим ключем `iit-123456.pfx` (крива m=257), пароль `123456`; відкритий ключ (big-endian) `01e0d6d2…c446cb` — той, що дає jkurwa | 2026-11-07: PKCS#8 розшифрував з PFX jkurwa (`pfx_parse` + `storeload`), сховище — як у рядку вище |
| `jdk-bc-dstu4145.jks` | Sun JKS, пароль `пароль`: ключ ДСТУ 4145 (крива m=257, PKCS#8 Bouncy Castle, `d` = `50bf5cd5…69d1a523`) з самопідписаним сертифікатом і довірений сертифікат `czo-test-ocsp-root.der` | 2026-11-07: ключ і сертифікат — Bouncy Castle 1.86, сховище — `KeyStore.getInstance("JKS")` OpenJDK 27.0.1 |
| `rust-dstu4145.jks` | Sun JKS, пароль `пароль`: той самий ключ у записі ІІТ (`d` little-endian), той самий сертифікат; алгоритм захисту ключа з параметром NULL, як у ПриватБанку | 2026-11-07: `JksKeyStore` з ua-cryptography-pki 0.1.6 (Rust) |

Конверт (CMS EnvelopedData) `jkurwa-enc-message.p7` — `enc_message.p7` з jkurwa 1.22.9: «123» від ключа
`jkurwa-key6929.der` сертифікату `jkurwa-self-signed-enc-40a0.cer`, зроблений із підміненим генератором,
що завжди повертає `12345678901234567890123456789012`. Допоміжна функція тестів jkurwa повертає всі 32 байти
замість запитаної довжини, тож UKM і IV у файлі мають по 32 байти (шифр узяв перші 8 байтів IV).

Списки відкликаних сертифікатів ЦЗО, завантажені 2026-11-06 з точок розповсюдження сертифікатів,
які ЦЗО видав, без змін:

| Файл | Звідки | Видавець | Номер | Записів |
|---|---|---|---|---|
| `czo-2020-full.crl` | http://czo.gov.ua/download/crls/CZO-2020-Full.crl | `czo-2020.der` | 343283 | 2 (серед них `05E19E2C…06010000` з `ocsp-czo-revoked.der`) |
| `czo-2020-delta.crl` | http://czo.gov.ua/download/crls/CZO-2020-Delta.crl | `czo-2020.der` | 343357 | 0 |
| `czo-2026-full.crl` | http://czo.gov.ua/download/crls/CZO-2026-Full.crl | `czo-2601.der` | 342847 | 0 |
| `czo-2026-delta.crl` | http://czo.gov.ua/download/crls/CZO-2026-Delta.crl | `czo-2601.der` | 343350 | 0 |

Генератор ДСТУ 4145 cryptonite (`PRNG_MODE_DSTU`) — `dstu4145/testdata/cryptonite_prng.txt`, 2026-11-07: вісім
випадків (сід, час засівання, 48 байтів виходу, дані для `prng_seed`, час повторного засівання, 32 байти виходу),
які друкує [`parity/cryptonite/prng.c`](../../parity/cryptonite/prng.c) — cryptonite з коміту `3618d340`
(архів GitHub, SHA-256 `7da75f28…f27d8b`) із годинником, підставленим замість `time(NULL)`. Сіди й дані — з
лінійного конгруентного генератора в `prng.c`; `make -C parity cryptonite` відтворює файл і порівнює байт у байт.

Конверти CMS EnvelopedData профілю UAPKI (Купина-256, Dstu7624Wrap, Калина-256/256-CFB) створені
2026-12-10 методом `ENCRYPT` UAPKI 3.0.0-dev з коміту
[`1996c0f`](https://github.com/specinfo-ua/UAPKI/tree/1996c0fe56dbbc69f5b00d67784a5bc3033b57fe)
для сертифіката `uapki-test-diia-encryption.cer`; UAPKI розшифрувала кожен методом `DECRYPT`.

| Файл | Що це | Вміст |
|---|---|---|
| `uapki-kupyna-kalyna-7.der` | KDF `1.2.804.2.1.1.1.1.3.7` (ДГ з кофактором) | `uacrypto UAPKI CMS reference` |
| `uapki-kupyna-kalyna-8.der` | KDF `1.2.804.2.1.1.1.1.3.8` (ДГ без кофактора) | те саме |
| `uapki-kupyna-kalyna-7-zero-x.der` | KDF …3.7; x спільної точки починається з нульового байта | байт `8a` |
| `uapki-kupyna-kalyna-8-zero-x.der` | KDF …3.8; так само | байт `8a` |
| `uapki-test-diia.p12` | ключі тестів UAPKI `library/test/data/test-diia.p12`, без змін, пароль `testpassword` | — |
| `uapki-test-diia-encryption.cer` | сертифікат ключа узгодження `library/test/data/certs/diia-test-kep-7775604.cer`, без змін | — |

SHA-256:

```text
044631507902a1a60323d65767ed670014247e18ed635ed8cda20448ef3d2942  uapki-kupyna-kalyna-7.der
9b1948a3a7fb402137795a1878013c620d26eaf910143d9dcde39013b4c484c3  uapki-kupyna-kalyna-8.der
542446b81f795297a7b602dcfc41211d260dea13b8d22dd5a04f3446c88bc0b3  uapki-kupyna-kalyna-7-zero-x.der
27d8b5c0043f188ade28651f31fcee912cf6b0c19b60bb130baad6a45939937f  uapki-kupyna-kalyna-8-zero-x.der
8093289f2dca2453f30dd239afe61c9ee5d8b51024b59a8664b2c7c14d43593a  uapki-test-diia.p12
400de869f3a72f14de1dbf193982d94b602b71b04fea66a2d3e539464df75e2d  uapki-test-diia-encryption.cer
```

Конверти з `zero-x` — по одному з 3000 конвертів UAPKI, на яких KDF, що обрізає нульові байти x (як для
ГОСТ 34.311), дає хибний ключ: шість із 1500 для …3.7 і чотири з 1500 для …3.8. Файли `.p12` і `.cer`
розповсюджуються за ліцензією BSD-2-Clause UAPKI (див. [`THIRD_PARTY_NOTICES.md`](../../THIRD_PARTY_NOTICES.md)).
Конверти UAPKI з тими самими параметрами, але новими випадковими ключами, створює й звіряє
`make -C parity uapki-cms`: UAPKI розкриває конверти `EncryptEnvelopedDataKalyna`, а uacrypto — конверти UAPKI
з обома KDF.

Конверти UAPKI [`v3.0.0-rc.1`](https://github.com/specinfo-ua/UAPKI/releases/tag/v3.0.0-rc.1) (коміт `6c1a532f`)
створені 2027-01-01 методом `ENCRYPT` з KDF `1.2.804.2.1.1.1.1.3.7`, вміст — `uacrypto UAPKI CMS reference`.
Відтоді UAPKI називає алгоритм `originatorKey` за базисом ключа й гешем KDF, а параметри — NULL
(Технічні специфікації до RFC 5652, наказ № 687 від 27.10.2020, п. 3):

| Файл | Що це |
|---|---|
| `uapki-rc1-pb.der` | `originatorKey` з `1.2.804.2.1.1.1.1.3.6.1.1` (поліноміальний базис), для `uapki-test-diia-encryption.cer` |
| `uapki-rc1-onb.der` | `originatorKey` з `1.2.804.2.1.1.1.1.3.6.1.2` (ОНБ), для `uapki-rc1-onb.cer` |
| `uapki-rc1-onb.cer`, `uapki-rc1-onb.p8` | тестовий одержувач на кривій M173 в ОНБ: самопідписаний сертифікат і ключ PKCS#8 без пароля, створені uacrypto |

```text
5023e269b2f6f95b6b1100929792b8ca2c31a1cf0f44ed5efe12a252ab7ff886  uapki-rc1-pb.der
3599b391ff9cdaa4b26ac365ef49143cf6d510441a99a68fdda247e2a5c36a44  uapki-rc1-onb.der
66933f458de695a2655539d085fd3c20ffc808410543c511c8987f0a9c756369  uapki-rc1-onb.cer
b4461ac57f8c1e12af7bb81b54863ec25e96906023446aeb0592eb113f3c5135  uapki-rc1-onb.p8
```

`uapki-sign-hash-sha256.p7s` — підпис чужого гешу: створено 2026-12-11 методом `SIGN` UAPKI того самого коміту
ключем підпису `5BC6C06E…4513315C` з `uapki-test-diia.p12` (як у `test/data/sign-pkcs12-memory.json` UAPKI).
Параметри: CAdES-BES, відокремлений, `signAlgo` ДСТУ 4145 + ГОСТ 34.311 (`1.2.804.2.1.1.1.1.3.1.1`),
`includeCert`, `includeTime`, а в `dataTbs` з `isDigest: true` — SHA-256 файла «Test\r\n»
(`7dd91e07…8f3b0b0f`) замість його гешу ГОСТ 34.311. Тож `digestAlgorithm` — ГОСТ 34.311, а `messageDigest` —
SHA-256. Метод `VERIFY` UAPKI дає `TOTAL-VALID` з цим гешем (`isDigest: true`) і `statusMessageDigest: INVALID`
з самим файлом. У підписі — сертифікат `library/test/data/certs/diia-test-sign-7775603.cer` UAPKI без змін.

```text
6007deddc82b8168e5c9550ea24acfe59f2b83fd3fd1c19566a13a47cd708093  uapki-sign-hash-sha256.p7s
```

Криві ДСТУ 4145 в оптимальному нормальному базисі (ОНБ):

| Файл | Що це |
|---|---|
| `uapki-onb-params.txt` | явні параметри (`DSTU4145ECBinary`) п'яти кривих, рядок — степінь поля, DER для алгоритму little-endian (`1.2.804.2.1.1.1.1.3.1.2`) і для big-endian (`…3.1.2.1.1`); у першому `b` і базова точка little-endian, у другому big-endian. Виписано 2026-12-24 з `library/common/pkix/dstu4145-params.c` UAPKI, коміт `db2da76` |
| `cryptonite-onb-cms.txt` | рядок для кожної кривої: назва, самопідписаний сертифікат, CMS SignedData з вмістом «договір <назва>» і ГОСТ 34.311, який підписав модуль `pkix` cryptonite (коміт `3618d340`) 2026-12-24 (`make -C parity cryptonite-cms`; сертифікати видав uacrypto, cryptonite їх перевірила) |

Відповіді cryptonite з того самого коміту для її іменованих параметрів, 2026-12-24, з ключами й секретами
підставного генератора ([`parity/cryptonite/params.c`](../../parity/cryptonite/params.c)); цілі числа й точки
little-endian, `make -C parity cryptonite-params` відтворює файли й порівнює байт у байт:

| Файл | Поля рядка |
|---|---|
| `dstu9311/testdata/cryptonite_sbox.txt` | ID 1–18, пакована таблиця, ключ, відкритий текст, шифротекст простої заміни |
| `gost3410/testdata/cryptonite_params.txt` | ID 1–5, `d`, `x‖y`, геш, `r`, `s` |
| `dstu4145/testdata/cryptonite_onb.txt` | степінь поля, `d`, стиснений ключ, геш, секрет підпису, `r`, `s` |

Контейнери, створені 2026-12-24 чужими засобами з новими ключами, які більше ніде не вжито:

| Файл | Засіб | Що це |
|---|---|---|
| `openssl-ec-key.der` | OpenSSL 4.1.1 | ключ P-256 у PKCS#8 без пароля |
| `openssl-ec-aes-sha{224,256,384,512}.p8` | OpenSSL 4.1.1, `pkcs8 -topk8 -v2 aes-256-cbc -v2prf hmacWithSHA…` | той самий ключ з паролем `пароль` |
| `openssl-ec-mac-sha{224,256,384,512}.p12` | OpenSSL 4.1.1, `pkcs12 -export … -macalg sha…` | той самий ключ, `friendlyName` «Ключ N», сертифікат і ЦСК, пароль `пароль` |
| `java-multi.jks` | keytool OpenJDK 21.0.13.1 | ключ EC «ключec» з паролем `keypass1`, ключ RSA «rsa» і довірений сертифікат «довірений»; пароль сховища `storepass` |
| `java-multi.p12` | keytool OpenJDK 21.0.13.1 | «rsa» і «довірений» з `java-multi.jks` у PKCS#12, пароль `storepass` |
