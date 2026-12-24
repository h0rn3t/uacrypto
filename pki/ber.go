package pki

import (
	"bytes"
	"encoding/asn1"
	"errors"
	"fmt"
	"math/big"
	"slices"
)

// maxBERDepth bounds the nesting toDER follows: deeper input is an error,
// not a stack overflow, which recover cannot catch.
const maxBERDepth = 64

var errBER = errors.New("pki: malformed BER")

// toDER re-encodes the BER value b in DER, as Bouncy Castle reads requests
// and CMS: indefinite lengths of constructed values and long or non-minimal
// length forms become minimal definite lengths, and a constructed OCTET
// STRING, the chunked eContent of a streamed SignedData, becomes one
// primitive OCTET STRING. The order of a SET OF and other constructed strings
// stay as they are, and DER input comes back byte for byte.
func toDER(b []byte) ([]byte, error) {
	return toDERForms(b, nil)
}

// berForms records the BER forms berValue meets.
type berForms struct {
	deepestLength int  // the deepest level of a length that is not DER, -1 for none
	chunked       bool // a constructed OCTET STRING
}

// maxIITLengthLevel is the deepest level, the outermost value being 0, at
// which the IIT library reads a BER length in a SignedData.
const maxIITLengthLevel = 6

// checkIITForms checks that the BER value b uses only the BER forms the IIT
// library reads in a SignedData: an indefinite or a non-minimal length down
// to level maxIITLengthLevel and DER below it, and no OCTET STRING in chunks.
// IIT refuses the others as malformed (0x21), or fails the signature or the
// certificate over them, so streamed signatures it does not verify fail here
// too.
func checkIITForms(b []byte) error {
	forms := berForms{deepestLength: -1}
	if _, err := toDERForms(b, &forms); err != nil {
		return err
	}
	if forms.chunked {
		return errors.New("pki: an OCTET STRING in chunks, which IIT does not read")
	}
	if forms.deepestLength > maxIITLengthLevel {
		return fmt.Errorf("pki: a BER length at level %d, deeper than IIT reads", forms.deepestLength)
	}
	return nil
}

// toDERForms is toDER that records the BER forms of b in forms when it is
// not nil.
func toDERForms(b []byte, forms *berForms) ([]byte, error) {
	der, rest, err := berValue(b, 0, forms)
	if err != nil {
		return nil, err
	}
	if len(rest) != 0 {
		return nil, errors.New("pki: trailing data after BER value")
	}
	return der, nil
}

// berValue reads the value at the start of b and returns it in DER and the
// rest of b, recording its BER forms in forms when it is not nil.
func berValue(b []byte, depth int, forms *berForms) (der, rest []byte, err error) {
	if depth > maxBERDepth {
		return nil, nil, errors.New("pki: BER nested too deep")
	}
	// identifier octets: a tag number of 31 or more continues in base 128
	n := 1
	if len(b) > 0 && b[0]&0x1f == 0x1f {
		for n < len(b) && b[n]&0x80 != 0 {
			n++
		}
		n++
	}
	if len(b) < n+1 || b[0] == 0 {
		return nil, nil, errBER // truncated, or end-of-contents outside an indefinite length
	}
	tag, constructed := b[:n], b[0]&0x20 != 0

	var content []byte
	if b[n] == 0x80 { // indefinite length, ended by 00 00
		if !constructed {
			return nil, nil, errBER
		}
		forms.length(depth)
		rest = b[n+1:]
		for {
			if len(rest) < 2 {
				return nil, nil, errBER
			}
			if rest[0] == 0 && rest[1] == 0 {
				rest = rest[2:]
				break
			}
			var child []byte
			if child, rest, err = berValue(rest, depth+1, forms); err != nil {
				return nil, nil, err
			}
			content = append(content, child...)
		}
	} else {
		length, start, minimal, err := definiteLength(b, n)
		if err != nil {
			return nil, nil, err
		}
		if !minimal {
			forms.length(depth)
		}
		body := b[start : start+length]
		rest = b[start+length:]
		if !constructed {
			content = body
		}
		for len(body) > 0 && constructed {
			var child []byte
			if child, body, err = berValue(body, depth+1, forms); err != nil {
				return nil, nil, err
			}
			content = append(content, child...)
		}
	}
	if b[0] == 0x24 { // constructed OCTET STRING: its chunks, already DER, join into one
		forms.chunk()
		var octets []byte
		for chunks := content; len(chunks) > 0; {
			var chunk asn1.RawValue
			if chunks, err = asn1.Unmarshal(chunks, &chunk); err != nil {
				return nil, nil, err
			}
			if chunk.Class != asn1.ClassUniversal || chunk.Tag != asn1.TagOctetString {
				return nil, nil, errBER
			}
			octets = append(octets, chunk.Bytes...)
		}
		tag, content = []byte{asn1.TagOctetString}, octets
	}
	return slices.Concat(tag, derLength(len(content)), content), rest, nil
}

// definiteLength reads the definite length whose octets start at b[n] and
// returns it, where the content starts, and whether DER would write it so.
func definiteLength(b []byte, n int) (length, start int, minimal bool, err error) {
	length, start = int(b[n]), n+1
	if length&0x80 != 0 {
		size := length & 0x7f
		if size > 4 || len(b) < start+size {
			return 0, 0, false, errBER
		}
		length = 0
		for _, c := range b[start : start+size] {
			length = length<<8 | int(c)
		}
		// DER takes the short form below 0x80 and no leading zero octet
		minimal = length >= 0x80 && b[start] != 0
		start += size
	} else {
		minimal = true
	}
	if len(b)-start < length {
		return 0, 0, false, errBER
	}
	return length, start, minimal, nil
}

// length records a length that is not DER at level depth.
func (f *berForms) length(depth int) {
	if f != nil {
		f.deepestLength = max(f.deepestLength, depth)
	}
}

// chunk records a constructed OCTET STRING.
func (f *berForms) chunk() {
	if f != nil {
		f.chunked = true
	}
}

// derLength returns the DER length octets of n.
func derLength(n int) []byte {
	if n < 0x80 {
		return []byte{byte(n)} //nolint:gosec // G115: n < 0x80
	}
	var octets []byte
	for ; n > 0; n >>= 8 {
		octets = append([]byte{byte(n)}, octets...)
	}
	return append([]byte{0x80 | byte(len(octets))}, octets...) //nolint:gosec // G115: an int has at most 8 octets
}

// checkDER checks that b is one DER value: minimal definite lengths at every
// level, and the DER form of BOOLEAN, INTEGER, ENUMERATED, BIT STRING, NULL,
// OBJECT IDENTIFIER, strings and SET.
func checkDER(b []byte) error {
	der, err := toDER(b)
	if err != nil {
		return err
	}
	if !bytes.Equal(der, b) {
		return errNotDER
	}
	return checkDERValues(b, 0)
}

var errNotDER = errors.New("pki: BER, not DER")

// checkDERValues checks the values in b, whose lengths are DER already.
func checkDERValues(b []byte, depth int) error {
	if depth > maxBERDepth {
		return errors.New("pki: DER nested too deep")
	}
	for len(b) > 0 {
		var v asn1.RawValue
		var err error
		if b, err = asn1.Unmarshal(b, &v); err != nil {
			return err
		}
		if v.IsCompound {
			if v.Class == asn1.ClassUniversal && v.Tag != asn1.TagSequence && v.Tag != asn1.TagSet {
				return errNotDER // a string in chunks
			}
			if err := checkDERValues(v.Bytes, depth+1); err != nil {
				return err
			}
			if v.Class == asn1.ClassUniversal && v.Tag == asn1.TagSet {
				values, err := rawValues(v.Bytes)
				if err != nil {
					return err
				}
				if !slices.IsSortedFunc(values, bytes.Compare) {
					return errNotDER
				}
			}
			continue
		}
		if v.Class != asn1.ClassUniversal {
			continue
		}
		switch v.Tag {
		case asn1.TagSequence, asn1.TagSet:
			return errNotDER
		case asn1.TagBoolean:
			err = unmarshal(v.FullBytes, new(bool))
		case asn1.TagInteger:
			err = unmarshal(v.FullBytes, new(*big.Int))
		case asn1.TagEnum:
			err = unmarshal(v.FullBytes, new(asn1.Enumerated))
		case asn1.TagBitString:
			err = unmarshal(v.FullBytes, new(asn1.BitString))
		case asn1.TagOID:
			err = unmarshal(v.FullBytes, new(asn1.ObjectIdentifier))
		case asn1.TagNull:
			if len(v.Bytes) != 0 {
				err = errNotDER
			}
		}
		if err != nil {
			return err
		}
	}
	return nil
}
