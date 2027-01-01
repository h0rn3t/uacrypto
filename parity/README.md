# Звірка з іншими реалізаціями

Диференціальна перевірка: uacrypto рахує випадкові (але відтворювані, з фіксованим зерном)
випадки, а Rust-бібліотеки, `crypto-dstu` (Go), jkurwa і `@li0ard/dstu` (JS) рахують те саме незалежно. Підписи йдуть в обидва
боки: чужі реалізації перевіряють підписи uacrypto і підписують ті самі геші тими самими ключами,
а uacrypto перевіряє їхні підписи.

```sh
cd parity
make
```

Потрібні `go`, `cargo`, `bun`, `curl`. `jkurwa` і `gost89` ставляться точно за `jkurwa/bun.lock`, `@li0ard/dstu` — за
`li0ard/bun.lock`, `crypto-dstu` — за `cryptodstu/go.sum`. Будь-яка розбіжність — ненульовий код виходу.

| Файл | Що робить |
|---|---|
| [`main.go`](main.go) | `gen` — випадки від uacrypto; `verify` — перевірка чужих підписів; `cms` — звірка CMS; `tsa` — CAdES-T зі справжнім TSA; `czo` — корпус ЦЗО; `envelope-gen`, `envelope-check` — конверти ([`envelope.go`](envelope.go)) |
| [`jkurwa/envelope.mjs`](jkurwa/envelope.mjs) | конверти CMS EnvelopedData у обидва боки з `jkurwa` |
| [`jkurwa/check.mjs`](jkurwa/check.mjs) | [`jkurwa`](https://github.com/dstucrypt/jkurwa) 1.22.9 (ДСТУ 4145) і [`gost89`](https://github.com/dstucrypt/gost89) 0.1.12 (ГОСТ 34.311, ГОСТ 28147: блок, CFB, імітовставка 32 і 64 біти) |
| [`cryptodstu/main.go`](cryptodstu/main.go) | [`crypto-dstu`](https://github.com/amaneshi/crypto-dstu) на коміті `d16ff7a` (ГОСТ 34.311, Купина, ГОСТ 28147: блок і CFB, Калина, ДСТУ 4145); окремий модуль, щоб основний лишався без залежностей |
| [`li0ard/check.mjs`](li0ard/check.mjs) | [`@li0ard/dstu`](https://github.com/li0ard/dstu) 0.2.0 (ГОСТ 34.311, Купина, ГОСТ 28147: блок, CFB, імітовставка 32 і 64 біти, Калина, ДСТУ 4145). ГОСТ 28147 там — модуль `dstu9311`: ДСТУ ГОСТ 28147:2009 (російською) втратив чинність 01.12.2025, а на заміну УкрНДНЦ прийняв українською ДСТУ 9311:2024 (наказ від 30.12.2024 № 339) |
| [`uapki/check.c`](uapki/check.c) | `uapkic` сертифікованої [UAPKI](https://github.com/specinfo-ua/UAPKI) (`make uapki`) |
| [`uapki/kalyna_modes.c`](uapki/kalyna_modes.c) | Калина GCM, CCM, лічильник, KW і KW-p з `uapkic` там, де приклади ДСТУ 7624 закінчуються (`make uapki-kalyna`): результат має збігатися з `kalyna/testdata/uapki_modes.txt`. KW-p двічі: доповнений за 15.4 і Б.2 ключ, обгорнутий `uapkic` як KW (`kwp`), і власний KW-p `uapkic` (`kwp-uapki`), який для ключа, що разом із полем довжини закінчується на межі блока, пропускає блок `80 00…`; `UnwrapPadded` читає обидва, а `uapkic` розгортає кожен `kwp` назад у ключ. Версія UAPKI — `UAPKI_REV` у `Makefile`; файл згенеровано 2026-12-24 |
| [`uapki/cms.c`](uapki/cms.c), [`uapki_envelope.go`](uapki_envelope.go) | конверти CMS з повною UAPKI через її JSON API (`make uapki-cms`) |
| [`rust/src/main.rs`](rust/src/main.rs) | `ua-cryptography-*` (зокрема `dstu7624` для Калини і `pki` для CMS), RustCrypto `kupyna`, `structured-dstu4145` |
| [`uakep/src/main.rs`](uakep/src/main.rs), [`cmp.go`](cmp.go) | пошук сертифікатів за протоколом CMP ІІТ з [`ua-kep`](https://github.com/dimm-com-ua/ua-kep) 1.3.0 (`make cmp`): для ключів `iit-123456.pfx` (обох разом і кожного окремо) перший запит `pki.CMPClient` має збігтися байт у байт, а зі збереженої відповіді Укргазбанку мають прочитатися ті самі сертифікати. Повторний запит за SKI на Купині-256 не звіряється: `ua-kep` його не робить |
| [`iit/`](iit) | бібліотека ІІТ «Користувач ЦСК» (EU Sign) через `dlopen`, окремий модуль із cgo |
| [`interop.go`](interop.go), [`interop_tools.go`](interop_tools.go) | підписи CMS і контейнери PKCS#8, PKCS#12, JKS в обидва боки: UAPKI через [`uapki/json.c`](uapki/json.c) (`make uapki-sign`), OpenSSL (`make openssl`), keytool (`make java`); підсумок — [матриця обміну](#матриця-обміну) |
| [`cryptonite/params.c`](cryptonite/params.c), [`cryptonite/cms.c`](cryptonite/cms.c) | таблиці замін, криві ГОСТ 34.10 і ДСТУ 4145 в ОНБ (`make cryptonite-params`); CMS з ДСТУ 4145 в ОНБ і ГОСТ 34.311 з модулем `pkix` (`make cryptonite-cms`) |
| [`cryptonite/prng.c`](cryptonite/prng.c) | генератор ДСТУ 4145 сертифікованої [cryptonite](https://github.com/privat-it/cryptonite) (`make cryptonite`) |

## Бібліотека ІІТ

ІІТ постачає сертифіковану бібліотеку лише бінарною й за власною ліцензією, тож у репозиторії її немає,
а [`iit/lib.go`](iit/lib.go) оголошує тільки ті кілька функцій, які викликає. Потрібні cgo і каталог
бібліотеки з її модулями; ключі, сертифікати й `osplm.ini` не потрібні:

```sh
make iit IIT_LIB=/шлях/до/euscp.dylib   # або euscp.so
```

Звірка тримає ІІТ і uacrypto прикладів зі стандартів (Купина-256 і Купина-512 з ДСТУ 7564, Калина 256/256
з ДСТУ 7624) і порівнює ГОСТ 34.311 (ДКЕ №1), Купину-256/384/512 на всіх довжинах до трьох блоків
Купини-512 і на кількох довгих, Калину-256 у режимі CFB (`kalyna.NewCFB`) на всіх довжинах до семи блоків і
MAC Калини-256 (`kalyna.CMAC`, 64, 128 і 256 біт) на всіх довжинах до чотирьох блоків. Чим ІІТ відрізняється:

- **Порожнє повідомлення** ІІТ не гешує й не автентифікує («Incorrect parameter»); uacrypto гешує його
  за стандартом, а MAC рахує як MAC одного нульового блока.
- **Неповні блоки CFB і MAC** ІІТ рахує так само, як сертифікована відкрита бібліотека
  [cryptonite](https://github.com/privat-it/cryptonite) і приклади ДСТУ 7624, а отже й uacrypto: хвіст CFB
  шифрується *останніми* байтами блока гами, а неповний останній блок MAC доповнюється `80 00…` і
  маскується E(`01 00…`) замість E(0). `ua-cryptography-dstu7624` бере перші байти гами CFB і такі MAC
  відхиляє.

## cryptonite

Генератор псевдовипадкових чисел, з яким cryptonite генерує ключі й підписує ДСТУ 4145 (`PRNG_MODE_DSTU`),
домішує поточний час, тож тестових векторів у cryptonite немає. `make cryptonite` завантажує вихідний код
cryptonite з фіксованого коміту (перевірка SHA-256), збирає генератор C-компілятором із годинником,
підставленим замість `time(NULL)`, друкує таблицю з восьми випадків, порівнює її байт у байт із
`dstu4145/testdata/cryptonite_prng.txt` і запускає `TestPRNGCryptonite`, який перевіряє на тій самій
таблиці `dstu4145.NewPRNG`, `Read` і `Seed`. Потрібні `curl` і `cc`; мережа — лише для першого завантаження.

## UAPKI

[UAPKI](https://github.com/specinfo-ua/UAPKI) — форк cryptonite з експертним висновком (2021).
`make uapki` завантажує вихідний код з фіксованого коміту (перевірка SHA-256), збирає `uapkic` (CMake,
статична бібліотека), компілює [`uapki/check.c`](uapki/check.c) і звіряє ГОСТ 34.311, Купину, ГОСТ 28147
(блок, CFB, імітовставка 32 і 64 біти), Калину й ДСТУ 4145 в обидва боки, а також спільний секрет ДСТУ 4145 з
кофактором і без нього (`ec_dh`, рядки `A`); підписи `uapkic` потім перевіряє
uacrypto. Потрібні `curl`, `cmake` і `cc`. `dstu4145_sign` бере лише геші довжиною 32, 48 і 64 байти,
тож однобайтові випадки пропускаються. Порядок байтів у `uapkic` змішаний (див. коментар у `check.c`):
`d` для `dstu4145_get_pubkey` little-endian, для `ec_init_sign` — big-endian; координати для
`ec_init_verify` big-endian, решта — little-endian, як у ІІТ.

`make uapki-cms` збирає всю бібліотеку UAPKI того самого коміту (CMake, C і C++, libcurl) і звіряє конверти CMS
EnvelopedData профілю UAPKI (Купина-256, `Dstu7624Wrap`, Калина-256/256-CFB) з ключем і сертифікатом її тестів
(`library/test/data/test-diia.p12`, `certs/diia-test-kep-7775604.cer`). `parity uapki-env-gen` пише конверти
`EncryptEnvelopedDataKalyna` з вмістом від 0 до 1000 байтів; [`uapki/cms.c`](uapki/cms.c) через `process()` відкриває
ключ, розкриває їх методом `DECRYPT` і порівнює вміст, а тоді шифрує той самий вміст методом `ENCRYPT` з KDF
`…3.7` (DH з кофактором) і `…3.8` (без кофактора); `parity uapki-env-check` розкриває ці конверти uacrypto.
Порожнього вмісту `ENCRYPT` не шифрує (`INVALID_PARAMETER`), тож у цьому напрямку його немає.

## Матриця обміну

Прогін 2026-12-24 на macOS (arm64), Go 1.27.5. «→» — uacrypto пише, чуже читає; «←» — навпаки.

| Формат | Профіль | Засіб | → | ← | Ціль |
|---|---|---|:-:|:-:|---|
| CMS SignedData | ДСТУ 4145 M257: ГОСТ 34.311, Купина-256, Купина-512 | UAPKI `db2da76` | ✅ | ✅ | `uapki-sign` |
| CMS SignedData | ДСТУ 4145 в ОНБ (5 кривих), Купина-256 | UAPKI `db2da76` | ✅ | ✅ | `uapki-sign` |
| CMS SignedData, сертифікат | ДСТУ 4145 в ОНБ (5 кривих), ГОСТ 34.311, OID `…3.1.2` | cryptonite `3618d34` | ✅ | ✅ | `cryptonite-cms` |
| CMS SignedData | ДСТУ 4145 в ОНБ, ГОСТ 34.311 | UAPKI `db2da76` | ❌ ¹ | ✅ ¹ | `uapki-sign` |
| CMS SignedData | ECDSA P-256 і P-384, RSA PKCS #1 v1.5 | UAPKI `db2da76` | ✅ | ✅ | `uapki-sign` |
| CMS SignedData, вкладений і відокремлений | ECDSA, RSA PKCS #1 v1.5, RSA-PSS; SHA-256, 384, 512 | OpenSSL 4.1.1 | ✅ | ✅ | `openssl` |
| CMS, кілька підписантів одразу | 12 підписантів ДСТУ (ПБ, ОНБ), ECDSA, RSA | UAPKI `db2da76` | ✅ | — | `uapki-sign` |
| CMS, доданий підпис (`AddSigners`) | до підпису UAPKI; 9 підписантів ECDSA й RSA | UAPKI, OpenSSL | ✅ | — | `uapki-sign`, `openssl` |
| PKCS#8 з паролем | AES-256-CBC, HMAC-SHA-224, 256, 384, 512 | OpenSSL 4.1.1 | ✅ | ✅ | `openssl` |
| PKCS#12 | AES-256-CBC, HMAC і MAC з SHA-224, 256, 384, 512 | OpenSSL 4.1.1 | ✅ | ✅ | `openssl` |
| PKCS#12 | профіль ІІТ (ГОСТ 28147, ГОСТ 34.311) | UAPKI `db2da76` | ✅ | ✅ | `uapki-sign` |
| PKCS#12 | AES-256-CBC; SHA-256 (→), SHA-256, 384, 512 (←); ключі ДСТУ (ПБ, ОНБ), ECDSA, RSA | UAPKI `db2da76` | ✅ | ✅ | `uapki-sign` |
| PKCS#12 | AES-256-CBC, SHA-256, довірений сертифікат, ланцюжки | keytool, OpenJDK 21.0.13.1 | ✅ | ✅ ² | `java` |
| JKS | ключі EC і RSA з різними паролями, довірений сертифікат, кирилиця в псевдонімах | keytool, OpenJDK 21.0.13.1 | ✅ | ✅ | `java` |
| JKS → PKCS#12 → JKS | те саме, без втрат | keytool, OpenJDK 21.0.13.1 | ✅ | — | `java` |
| PKCS#11 | ECDSA, RSA, RSA-PSS: CMS, X.509, CRL, OCSP | SoftHSM 2.6.1 (контейнер) | ✅ | — | `hsm` |

¹ UAPKI не знає OID підпису `1.2.804.2.1.1.1.1.3.1.2` і відповідає `UNSUPPORTED_ALG`, а сама підписує ключем в
ОНБ під `…3.1.1`; `pki` такий підпис читає. OID `…3.1.2` пише й читає cryptonite.
² Файл, який keytool зробив з JKS чи PKCS#12 uacrypto, а також `pki/testdata/java-multi.p12`.

Не перевірено, бо немає середовища або засобу:

- **ІІТ**: `make iit` звіряє геші й «Калину», а не CMS. Підписи одним ключем ДСТУ не змінилися ні на байт
  (`TestSignedBytesUnchanged`), але CMS з кількома підписантами й PKCS#12 з AES бібліотеці ІІТ не давали.
- **JKS і PKCS#12 з ключем ДСТУ 4145 у Java**: keytool бачить запис, але сам ключ без провайдера Bouncy Castle не
  розбирає; у звірці ДСТУ — лише в сертифікаті.
- **HMAC-SHA-224 з UAPKI**: вона його не пише.
- **Фізичний HSM і механізм ДСТУ 4145 у PKCS#11**: див. [`hsm/README.md`](../hsm/README.md#перевірка-на-фізичному-hsm).
- **Справжні сервери OCSP** з пакетними чи підписаними запитами: перевірено лише між клієнтом і сервером uacrypto.

## Формати, які треба узгоджувати

- **ІІТ, `structured-dstu4145`, `jkurwa`, uacrypto** подають геш у ДСТУ 4145 так, як його
  видала геш-функція (байти ГОСТ 34.311 як little-endian число); підпис у форматі ІІТ — `r‖s`,
  кожне little-endian.
- **ГОСТ 34.311 порожнього повідомлення.** Заключний етап стандарту (`H := f(H, M')`) безумовний:
  uacrypto, як сертифіковані cryptonite й UAPKI і `crypto-dstu`, гешує нульовий блок доповнення й для
  порожнього повідомлення (`5df74e64…`). `ua-cryptography-gost`, `ua-cryptography-pki`, `structured-dstu4145`
  `gost89` і `@li0ard/dstu` цей крок пропускають (`da37bdf4…`), тож у звірці з ними порожні повідомлення ГОСТ 34.311 і CMS над
  порожнім вмістом з ГОСТ 34.311 пропускаються. ІІТ порожнього повідомлення не гешує зовсім.
- **`crypto-dstu`** читає геш, який йому дають, як big-endian, тож звірка подає геш розвернутим, а підпис
  передає як числа `r`, `s`.
- **`@li0ard/dstu`**, як і `ua-cryptography-dstu4145`, геш читає big-endian, а підпис кодує `s‖r` big-endian.
- **`ua-cryptography-dstu4145`** іде буквою стандарту: геш старшим байтом уперед (розвернутий
  вихід ГОСТ 34.311), підпис `D = S‖R` big-endian. Математика та сама, але без перетворення цих
  двох форматів підписи між ним і рештою не перевіряються.
- **Імітовставку ГОСТ 28147 повідомлення рівно з одного блока** `gost89` рахує, як OpenSSL GOST engine, над цим
  блоком і дописаним нульовим блоком; uacrypto, як cryptonite (`gost28147_final_mac`), — над одним блоком. Звірка
  такі випадки пропускає; на решті довжин, зокрема порожньому повідомленні й неповних блоках, MAC збігається.
  Гамування (`dstu9311.NewCTR`) у `gost89` немає.
- **Імітовставку ГОСТ 28147 порожнього повідомлення** `@li0ard/dstu` рахує над нульовим блоком доповнення;
  uacrypto, як cryptonite й UAPKI, дає нульову імітовставку. Звірка цей випадок пропускає.
- **`jkurwa`** має лише 3 з 10 кривих ДСТУ 4145 (191, 257 і 431 біт), решту випадків підписів звірка
  пропускає. Нульовий геш, який ДСТУ 4145 замінює на 1, `jkurwa` не підписує («Pass non zero value»)
  і відхиляє правильний підпис такого гешу, тож ці випадки теж пропускаються.
