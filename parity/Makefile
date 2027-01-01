# Звірка uacrypto з Rust-бібліотеками, crypto-dstu (Go), jkurwa і @li0ard/dstu (JS). Потрібні go, cargo, bun, curl.
#   make          — уся звірка; ненульовий код виходу, якщо хоч щось розійшлося
#   make tsa      — CAdES-T з позначками часу справжнього TSA (мережа; TSA_URL змінює сервер)
#   make czo      — перевірити підписи всіх ДСТУ-сертифікатів пакета ЦЗО (окремо: пакет оновлюється)
#   make iit IIT_LIB=…/euscp.dylib — звірка з бібліотекою ІІТ «Користувач ЦСК» (окремо: вона не постачається з репозиторієм)
#   make cryptonite — генератор ДСТУ 4145 cryptonite (C-компілятор; вихідний код завантажується за фіксованим комітом)
#   make uapki    — звірка з uapkic, бібліотекою примітивів UAPKI (cmake і C-компілятор; код за фіксованим комітом)
#   make uapki-cms — конверти CMS з Купиною й Калиною в обидва боки з повною UAPKI (cmake, C і C++, libcurl)
#   make cryptonite-params — таблиці замін, криві ГОСТ 34.10 і ДСТУ 4145 в ОНБ: еталонні таблиці testdata з cryptonite
#   make cryptonite-cms — CMS з ДСТУ 4145 в ОНБ і ГОСТ 34.311 в обидва боки з модулем pkix cryptonite (потрібна iconv)
#   make uapki-sign — підписи CMS (ДСТУ в ПБ та ОНБ, ECDSA, RSA) і PKCS#12 в обидва боки з повною UAPKI
#   make cmp      — запит CMP ІІТ і розбір відповіді: ті самі, що в ua-kep (Rust); відповідь збережена, мережі не треба
#   make openssl  — підписи CMS (ECDSA, RSA, RSA-PSS), PKCS#8 і PKCS#12 в обидва боки з OpenSSL (OPENSSL змінює програму)
#   make java     — PKCS#12 і JKS в обидва боки з keytool (KEYTOOL змінює програму)
#   make hsm      — модуль hsm із SoftHSM у контейнері (потрібен docker)
#   make clean    — прибрати згенероване

TSA_URL    ?= http://ca.diia.gov.ua/services/tsp/
CZO_URL    := https://czo.gov.ua/download/certificates/CACertificates.p7b
CZO_SHA256 := efc6a4ecf5ca10dd099335fbf2c1173d597110b4eb431cb89652e7b7369029c4
OUT        := out
CRYPTONITE_REV    := 3618d340d22e27a6becf97d89c453f8e64068a39
CRYPTONITE_SHA256 := 7da75f28041682c38a7d274dbde64f4d68a1d21f5eb8617e8330ab93c5f27d8b
CRYPTONITE_URL    := https://github.com/privat-it/cryptonite/archive/$(CRYPTONITE_REV).tar.gz
CRYPTONITE_SRC    := $(OUT)/cryptonite-$(CRYPTONITE_REV)/src/cryptonite/c
UAPKI_REV    := db2da76d5bd0649040662b7a30fc552d6a98defc
UAPKI_SHA256 := 3032935f0b472a7c20aee2e4f2a0cfa995d437b3172bd41b0a0ed1d5f611aca0
UAPKI_URL    := https://github.com/specinfo-ua/UAPKI/archive/$(UAPKI_REV).tar.gz
UAPKIC_SRC   := $(OUT)/UAPKI-$(UAPKI_REV)/library/uapkic
UAPKIC_BUILD := $(OUT)/uapkic-build-$(UAPKI_REV)
UAPKIC_LIB   := $(UAPKIC_BUILD)/libuapkic.a
UAPKI_LIB    := $(OUT)/UAPKI-$(UAPKI_REV)/library
UAPKI_BUILD  := $(OUT)/uapki-cms-build-$(UAPKI_REV)
UAPKI_DATA   := $(UAPKI_LIB)/test/data
CC         ?= cc
CMAKE      ?= cmake
BUN        ?= bun
OPENSSL    ?= $(shell command -v openssl)
KEYTOOL    ?= $(if $(JAVA_HOME),$(JAVA_HOME)/bin/keytool,$(shell command -v keytool))
CRYPTONITE_CMS_DIRS := cryptonite/c pthread/c asn1/c pkix/c/api pkix/c/crypto pkix/c/engine pkix/c/struct storage/c

.PHONY: all cms envelope tsa czo iit cryptonite cryptonite-params cryptonite-cms uapki-sign openssl java cmp hsm uapki uapki-kalyna uapki-cms clean
SIGS := $(addprefix $(OUT)/,rust_sigs.txt cryptodstu_sigs.txt jkurwa_sigs.txt li0ard_sigs.txt)
all: $(OUT)/cases.txt $(SIGS) cms envelope
	cat $(SIGS) > $(OUT)/foreign_sigs.txt
	go run . verify $(OUT)/foreign_sigs.txt

# CMS: ua-cryptography-pki випускає ключі й сертифікати та підписує, uacrypto перевіряє і підписує тими самими
# ключами, ua-cryptography-pki перевіряє підписи uacrypto
cms: rust/src/main.rs rust/Cargo.toml rust/Cargo.lock main.go $(wildcard ../*/*.go)
	mkdir -p $(OUT)
	cargo run --release --locked -q --manifest-path rust/Cargo.toml -- cms-gen $(OUT)/rust_cms.txt
	go run . cms $(OUT)/rust_cms.txt $(OUT)/go_cms.txt
	cargo run --release --locked -q --manifest-path rust/Cargo.toml -- cms-verify $(OUT)/go_cms.txt

$(OUT)/cases.txt: main.go $(wildcard ../*/*.go)
	mkdir -p $(OUT)
	go run . gen > $@.tmp && mv $@.tmp $@

$(OUT)/rust_sigs.txt: $(OUT)/cases.txt rust/src/main.rs rust/Cargo.toml rust/Cargo.lock
	cargo run --release --locked -q --manifest-path rust/Cargo.toml -- $(OUT)/cases.txt $@

# crypto-dstu — окремий модуль: основний модуль лишається без залежностей
$(OUT)/cryptodstu_sigs.txt: $(OUT)/cases.txt cryptodstu/main.go cryptodstu/go.mod cryptodstu/go.sum
	cd cryptodstu && go run . ../$(OUT)/cases.txt ../$@

li0ard/node_modules: li0ard/package.json li0ard/bun.lock
	cd li0ard && $(BUN) install --frozen-lockfile
	touch $@

$(OUT)/li0ard_sigs.txt: $(OUT)/cases.txt li0ard/check.mjs li0ard/node_modules
	$(BUN) li0ard/check.mjs $(OUT)/cases.txt $@

# jkurwa і gost89 ставляться точно за bun.lock
jkurwa/node_modules: jkurwa/package.json jkurwa/bun.lock
	cd jkurwa && $(BUN) install --frozen-lockfile
	touch $@

# Конверти (CMS EnvelopedData): jkurwa розкриває конверти uacrypto і шле вміст назад, uacrypto розкриває відповіді
envelope: main.go envelope.go jkurwa/envelope.mjs jkurwa/node_modules $(wildcard ../*/*.go)
	mkdir -p $(OUT)
	go run . envelope-gen $(OUT)/go_env.txt
	$(BUN) jkurwa/envelope.mjs $(OUT)/go_env.txt $(OUT)/jkurwa_env.txt
	go run . envelope-check $(OUT)/go_env.txt $(OUT)/jkurwa_env.txt

$(OUT)/jkurwa_sigs.txt: $(OUT)/cases.txt jkurwa/check.mjs jkurwa/node_modules
	$(BUN) jkurwa/check.mjs $(OUT)/cases.txt $@

tsa: cms $(OUT)/CACertificates.p7b
	cargo run --release --locked -q --manifest-path rust/Cargo.toml -- cades-t $(TSA_URL) $(OUT)/rust_t.txt
	go run . tsa $(TSA_URL) $(OUT)/rust_cms.txt $(OUT)/rust_t.txt $(OUT)/go_t.txt
	cargo run --release --locked -q --manifest-path rust/Cargo.toml -- cms-verify $(OUT)/go_t.txt $(OUT)/CACertificates.p7b

$(OUT)/CACertificates.p7b:
	mkdir -p $(OUT)
	curl -fsSL -o $@.tmp $(CZO_URL)
	echo "$(CZO_SHA256)  $@.tmp" | shasum -a 256 -c - || { echo "пакет ЦЗО оновився: перевірте його і змініть CZO_SHA256"; exit 1; }
	mv $@.tmp $@

czo: $(OUT)/CACertificates.p7b
	go run . czo $<

# Окремий модуль із cgo: основний модуль лишається без cgo. Бібліотека ІІТ поруч із своїми модулями
# (osi, cspe, …), без ключів і без osplm.ini.
iit:
	@test -n "$(IIT_LIB)" || { echo "вкажіть IIT_LIB=/шлях/до/euscp.dylib (або euscp.so)"; exit 1; }
	mkdir -p $(OUT)
	cd iit && go build -o ../$(OUT)/iit .
	$(OUT)/iit $(IIT_LIB)

$(CRYPTONITE_SRC):
	mkdir -p $(OUT)
	curl -fsSL -o $(OUT)/cryptonite.tar.gz.tmp $(CRYPTONITE_URL)
	echo "$(CRYPTONITE_SHA256)  $(OUT)/cryptonite.tar.gz.tmp" | shasum -a 256 -c -
	tar -xzf $(OUT)/cryptonite.tar.gz.tmp -C $(OUT)
	rm $(OUT)/cryptonite.tar.gz.tmp

# Генератор ДСТУ 4145 (PRNG_MODE_DSTU): cryptonite з годинником, підставленим замість time(NULL), друкує
# таблицю випадків; вона має збігтися з ../dstu4145/testdata/cryptonite_prng.txt, на якій uacrypto перевіряє NewPRNG
cryptonite: $(CRYPTONITE_SRC) cryptonite/prng.c
	sed 's/return (uint64_t)time(NULL);/{ extern uint64_t fake_time; return fake_time; }/' \
		$(CRYPTONITE_SRC)/dstu4145_prng_internal.c > $(OUT)/cryptonite_prng_internal.c
	grep -q fake_time $(OUT)/cryptonite_prng_internal.c
	$(CC) -w -DCRYPTONITE_EXPORT= -I$(CRYPTONITE_SRC) -I$(CRYPTONITE_SRC)/../../pthread/c -o $(OUT)/cryptonite_prng cryptonite/prng.c \
		$(OUT)/cryptonite_prng_internal.c $(addprefix $(CRYPTONITE_SRC)/,prng.c gost28147.c gost34_311.c \
		byte_array.c byte_array_internal.c byte_utils_internal.c stacktrace.c word_internal.c math_int_internal.c math_gfp_internal.c rs.c) \
		$(CRYPTONITE_SRC)/../../pthread/c/pthread_impl.c
	$(OUT)/cryptonite_prng > $(OUT)/cryptonite_prng.txt
	cmp $(OUT)/cryptonite_prng.txt ../dstu4145/testdata/cryptonite_prng.txt
	go test -count=1 -run TestPRNGCryptonite ../dstu4145

# Відповіді cryptonite для її іменованих параметрів, на яких тестуються NamedSbox, NamedCurve і NamedCurveONB;
# генератор випадкових чисел підставний (cryptonite/params.c), тож таблиці відтворювані байт у байт
cryptonite-params: $(CRYPTONITE_SRC) cryptonite/params.c
	$(CC) -w -DCRYPTONITE_EXPORT= -I$(CRYPTONITE_SRC) -I$(CRYPTONITE_SRC)/../../pthread/c -o $(OUT)/cryptonite_params cryptonite/params.c \
		$(filter-out $(addprefix $(CRYPTONITE_SRC)/,prng.c dstu4145_prng_internal.c rsa.c dsa.c des.c aes.c),$(wildcard $(CRYPTONITE_SRC)/*.c)) \
		$(CRYPTONITE_SRC)/../../pthread/c/pthread_impl.c
	$(OUT)/cryptonite_params sbox | cmp - ../dstu9311/testdata/cryptonite_sbox.txt
	$(OUT)/cryptonite_params gost3410 | cmp - ../gost3410/testdata/cryptonite_params.txt
	$(OUT)/cryptonite_params onb | cmp - ../dstu4145/testdata/cryptonite_onb.txt
	go test -count=1 -run Cryptonite ../dstu9311 ../gost3410 ../dstu4145

# UAPKI підписує ключами в ОНБ, але OID підпису з ГОСТ 34.311 в ОНБ (1.2.804.2.1.1.1.1.3.1.2) не знає; cryptonite знає
$(OUT)/cryptonite_cms: $(CRYPTONITE_SRC) cryptonite/cms.c
	$(CC) -w -O1 -DCRYPTONITE_EXPORT= -DCRYPTONITE_PKIX_EXPORT= $(foreach d,$(CRYPTONITE_CMS_DIRS),-I$(CRYPTONITE_SRC)/../../$(d)) -o $@ cryptonite/cms.c \
		$(wildcard $(CRYPTONITE_SRC)/*.c $(foreach d,$(filter-out cryptonite/c pthread/c storage/c,$(CRYPTONITE_CMS_DIRS)),$(CRYPTONITE_SRC)/../../$(d)/*.c)) \
		$(CRYPTONITE_SRC)/../../pthread/c/pthread_impl.c $(if $(filter Darwin,$(shell uname)),-liconv)

cryptonite-cms: $(OUT)/cryptonite_cms
	go run . cryptonite-gen $(OUT)/cryptonite_cms_go.txt
	$(OUT)/cryptonite_cms $(OUT)/cryptonite_cms_go.txt $(OUT)/cryptonite_cms.txt
	go run . cryptonite-check $(OUT)/cryptonite_cms.txt

$(UAPKIC_SRC):
	mkdir -p $(OUT)
	curl -fsSL -o $(OUT)/uapki.tar.gz.tmp $(UAPKI_URL)
	echo "$(UAPKI_SHA256)  $(OUT)/uapki.tar.gz.tmp" | shasum -a 256 -c -
	tar -xzf $(OUT)/uapki.tar.gz.tmp -C $(OUT)
	rm $(OUT)/uapki.tar.gz.tmp

$(UAPKIC_LIB): $(UAPKIC_SRC)
	$(CMAKE) -S $(UAPKIC_SRC) -B $(UAPKIC_BUILD) -DUAPKI_LIBS_TYPE=STATIC -DUAPKI_DISABLE_COPY=ON
	$(CMAKE) --build $(UAPKIC_BUILD)

# UAPKI — сертифікований форк cryptonite: ГОСТ 34.311, Купина, ГОСТ 28147 (блок, CFB, імітовставка), Калина
# і ДСТУ 4145 в обидва боки
uapki: $(OUT)/cases.txt $(UAPKIC_LIB) uapki/check.c
	$(CC) -std=c99 -D_POSIX_C_SOURCE=200809L -O2 -I$(UAPKIC_SRC)/include -o $(OUT)/uapki_check uapki/check.c $(UAPKIC_LIB) -lpthread
	$(OUT)/uapki_check $(OUT)/cases.txt $(OUT)/uapki_sigs.txt
	go run . verify $(OUT)/uapki_sigs.txt

# Калина GCM, CCM і KW там, де приклади ДСТУ 7624 закінчуються: результат uapkic має збігатися з
# kalyna/testdata/uapki_modes.txt байт у байт
uapki-kalyna: $(UAPKIC_LIB) uapki/kalyna_modes.c
	$(CC) -std=c99 -D_POSIX_C_SOURCE=200809L -O2 -I$(UAPKIC_SRC)/include -o $(OUT)/uapki_kalyna_modes uapki/kalyna_modes.c $(UAPKIC_LIB) -lpthread
	$(OUT)/uapki_kalyna_modes > $(OUT)/uapki_modes.txt
	cmp $(OUT)/uapki_modes.txt ../kalyna/testdata/uapki_modes.txt
	go test -count=1 -run TestUAPKIModes ../kalyna

$(UAPKI_BUILD)/built: $(UAPKIC_SRC)
	$(CMAKE) -S $(UAPKI_LIB) -B $(UAPKI_BUILD) -DUAPKI_DISABLE_COPY=ON
	$(CMAKE) --build $(UAPKI_BUILD)
	touch $@

# Конверти CMS EnvelopedData профілю UAPKI (Купина-256, Dstu7624Wrap, Калина-256/256-CFB) з ключем і сертифікатом
# її тестів: UAPKI розкриває конверти uacrypto, uacrypto — конверти UAPKI з обома KDF (…3.7 і …3.8)
uapki-cms: $(UAPKI_BUILD)/built uapki/cms.c main.go uapki_envelope.go $(wildcard ../*/*.go)
	$(CC) -std=c99 -D_POSIX_C_SOURCE=200809L -O2 -I$(UAPKI_LIB)/uapki/include -o $(OUT)/uapki_cms uapki/cms.c \
		-L$(UAPKI_BUILD)/uapki -luapki $(foreach d,uapki uapkic uapkif,-Wl,-rpath,$(abspath $(UAPKI_BUILD))/$(d))
	go run . uapki-env-gen $(UAPKI_DATA)/test-diia.p12 $(UAPKI_DATA)/certs/diia-test-kep-7775604.cer $(OUT)/uapki_env_go.txt
	mkdir -p $(OUT)/uapki-cms-run
	cd $(OUT)/uapki-cms-run && $(abspath $(OUT))/uapki_cms $(abspath $(UAPKI_BUILD))/cm-pkcs12/ \
		$(abspath $(OUT))/uapki_env_go.txt $(abspath $(OUT))/uapki_env.txt
	go run . uapki-env-check $(UAPKI_DATA)/test-diia.p12 $(UAPKI_DATA)/certs/diia-test-kep-7775604.cer $(OUT)/uapki_env.txt

uapki-sign: $(UAPKI_BUILD)/built uapki/json.c
	$(CC) -std=c99 -D_POSIX_C_SOURCE=200809L -O2 -I$(UAPKI_LIB)/uapki/include -o $(OUT)/uapki_json uapki/json.c \
		-L$(UAPKI_BUILD)/uapki -luapki $(foreach d,uapki uapkic uapkif,-Wl,-rpath,$(abspath $(UAPKI_BUILD))/$(d))
	go run . uapki-sign $(abspath $(OUT))/uapki_json $(abspath $(UAPKI_BUILD))/cm-pkcs12/

openssl:
	go run . openssl $(OPENSSL)

java:
	go run . java $(KEYTOOL)

# Пошук сертифікатів за протоколом CMP ІІТ. Окремий крейт: ua-kep тягне багато залежностей, решті звірки не потрібних
cmp:
	mkdir -p $(OUT)
	go run . cmp-gen ../pki/testdata/iit-123456.pfx ../pki/testdata/cmp-ukrgasbank.der ../pki/testdata/ukrgasbank-tsp.der $(OUT)/go_cmp.txt
	cargo run --release --locked -q --manifest-path uakep/Cargo.toml -- $(OUT)/go_cmp.txt

# Тести модуля hsm із SoftHSM у контейнері: у систему нічого не ставиться
hsm:
	docker build -t uacrypto-hsm-test ../hsm
	docker run --rm -v "$(abspath ..)":/src:ro -v "$(shell go env GOMODCACHE)":/go/pkg/mod:ro uacrypto-hsm-test

clean:
	rm -rf $(OUT) rust/target uakep/target jkurwa/node_modules li0ard/node_modules
