module github.com/h0rn3t/uacrypto/hsm

go 1.27

require (
	github.com/h0rn3t/uacrypto v0.3.0
	github.com/miekg/pkcs11 v1.1.2
)

// Serves builds in this repository only.
replace github.com/h0rn3t/uacrypto => ../
