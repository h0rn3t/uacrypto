# hsm — ключі HSM для uacrypto

Окремий модуль Go з cgo: підписує через PKCS#11 ключами, які не залишають пристрою, і дає їх `pki` як
`pki.KeyProvider`. Основний модуль лишається чистим Go без залежностей; тут залежність одна —
[`github.com/miekg/pkcs11`](https://github.com/miekg/pkcs11).

```go
module := pkcs11.New("/usr/lib/softhsm/libsofthsm2.so")
// Initialize, OpenSession і Login — справа викликача; PIN модуль hsm не бачить
provider := hsm.New(module, session, hsm.Options{})
signer, err := pki.NewProviderSigner(ctx, provider, hsm.KeyID([]byte{0x01})) // CKA_ID ключа
if err != nil {
	return err
}

// ЦСК: сертифікат, CRL, відповідь OCSP
der, err := pki.IssueCertificate(ctx, rand.Reader, template, ca, subjectSPKI, signer, pki.ECDSASHA256)
crl, err := pki.IssueRevocationList(ctx, rand.Reader, list, ca, signer, pki.ECDSASHA256)
resp, err := pki.IssueOCSPResponse(ctx, rand.Reader, answer, responder, signer, pki.ECDSASHA256)
// підпис документа
p7s, err := pki.CreateSignedData(ctx, rand.Reader, file, []pki.CMSSigner{{Certificate: cert, Key: signer, Profile: pki.ECDSASHA256}}, pki.SignedDataOptions{Detached: true})
```

Сеанс PKCS#11 робить одну дію за раз, тож виклики одного `Provider` чекають один на одного; для паралельних
підписів відкрийте кілька сеансів. Виклик, що вже виконується, PKCS#11 перервати не вміє: скасований `ctx`
зупиняє до виклику або відкидає підпис після нього.

## ДСТУ 4145

У PKCS#11 немає стандартного механізму ДСТУ 4145, кожен виробник має свій номер. Його задають `Options`:

- `DSTU4145Mechanism` — механізм, який підписує готовий геш і повертає `r‖s` little-endian;
- `DSTU4145KeyType` — `CKA_KEY_TYPE` таких ключів;
- сертифікат ключа має лежати на пристрої під тим самим `CKA_ID`.

У нумерації UAPKI (`pkcs11t-ua.h`) це `0x80420031` і `0x80420131`. Номери вашого пристрою — в документації
виробника. Якщо пристрій повертає підпис в іншому кодуванні, `pki` його відхилить: кожен підпис перевіряється
відкритим ключем, перш ніж потрапити в документ.

## Перевірка з SoftHSM

```sh
make -C ../parity hsm   # Docker; SoftHSM у систему не ставиться
```

Тести створюють у тимчасовому токені ключі P-256, P-384, P-521 і RSA-2048 з `CKA_EXTRACTABLE = false`, підписують
ними CMS, сертифікати, CRL, запити й відповіді OCSP кожним профілем, а також перевіряють, що значення ключа
пристрій не віддає, що закритий сеанс — помилка і що відсутній механізм не замінюється іншим.

## Перевірка на фізичному HSM

Потрібні: ключ для підпису з `CKA_SIGN` і відомим `CKA_ID`, відкритий ключ з тим самим `CKA_ID` (для ДСТУ 4145 —
сертифікат), бібліотека PKCS#11 виробника, PIN користувача. Тест **нічого не створює і не змінює** на пристрої,
але підписує тестові дані: беріть тестовий ключ, а не ключ чинного ЦСК.

1. Дізнайтеся слот і `CKA_ID`, наприклад `pkcs11-tool --module <бібліотека> -L` і `… --login -O`.
2. Запустіть тест. PIN передавайте через змінну оточення, а не в аргументах команди:

   ```sh
   cd hsm
   read -rs HSM_PIN && export HSM_PIN
   HSM_LIB=<бібліотека> HSM_SLOT=0 HSM_KEY_ID=<CKA_ID у hex> go test -count=1 -v -run TestDevice .
   ```

   Для ДСТУ 4145 додайте `HSM_DSTU_MECHANISM=0x…` і `HSM_DSTU_KEY_TYPE=0x…`.
3. Тест друкує виробника, модель і мікропрограму пристрою та кожен профіль, яким підписав CMS, сертифікат, CRL,
   запит і відповідь OCSP. Допишіть рядок у таблицю нижче.

| Пристрій | Мікропрограма | Дата | Профілі | Результат |
|---|---|---|---|---|
| SoftHSM 2.6.1 (програмний, `make hsm`) | — | 2026-12-24 | ECDSA, RSA, RSA-PSS з SHA-256/384/512 | пройшов |
| фізичний HSM | — | — | ECDSA, RSA, RSA-PSS | **неперевірено**: пристрою немає |
| фізичний HSM | — | — | ДСТУ 4145 | **неперевірено**: пристрою немає, а SoftHSM механізму не має |
