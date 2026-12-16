package kalyna

import (
	"math"
	"slices"
	"testing"
)

func TestIncrementLE(t *testing.T) {
	t.Parallel()
	tests := []struct{ in, want []byte }{
		{[]byte{0x00, 0x00}, []byte{0x01, 0x00}},
		{[]byte{0xff, 0x00}, []byte{0x00, 0x01}},
		{[]byte{0xff, 0x01}, []byte{0x00, 0x02}},
		{[]byte{0xff, 0xff, 0xff}, []byte{0x00, 0x00, 0x00}},
	}
	for _, tt := range tests {
		got := slices.Clone(tt.in)
		incrementLE(got)
		if !slices.Equal(got, tt.want) {
			t.Errorf("incrementLE(%x) = %x, want %x", tt.in, got, tt.want)
		}
	}
}

func TestModeLengthBounds(t *testing.T) {
	t.Parallel()
	// GCM length fields are l/2 bits (12.2), 64 at least: 2^61-1 bytes fit,
	// 2^61 do not. 2^32 bytes, which a 32-bit field would refuse, fit.
	for _, tt := range []struct {
		n       uint64
		wantErr bool
	}{
		{0, false},
		{math.MaxUint32 + 1, false},
		{1<<61 - 1, false},
		{1 << 61, true},
	} {
		if tt.n > math.MaxInt {
			continue
		}
		if err := fitsBitLength(int(tt.n)); (err != nil) != tt.wantErr {
			t.Errorf("fitsBitLength(%d) error = %v, want error %v", tt.n, err, tt.wantErr)
		}
	}
	if err := fitsBitLength(-1); err == nil {
		t.Error("fitsBitLength(-1) error = nil, want error")
	}
	limit := int(min(uint64(math.MaxUint32), uint64(math.MaxInt))/6) + 1
	steps, err := wrapSteps(limit)
	if err != nil || steps != (limit-1)*6 {
		t.Errorf("wrapSteps(%d) = %d, %v; want %d, nil", limit, steps, err, (limit-1)*6)
	}
	for _, halves := range []int{0, 1, limit + 1, math.MaxInt} {
		if steps, err := wrapSteps(halves); err == nil {
			t.Errorf("wrapSteps(%d) = %d, nil; want error", halves, steps)
		}
	}
}

func TestCCMWideLength(t *testing.T) {
	t.Parallel()
	n := uint64(math.MaxUint32) + 1
	if n > math.MaxInt {
		t.Skip("requires a 64-bit int")
	}
	if (&CCM{nb: 4}).checkLength(int(n)) == nil {
		t.Fatal("accepted 2^32 in four bytes")
	}
	if err := (&CCM{nb: 5}).checkLength(int(n)); err != nil {
		t.Fatal(err)
	}
	var field [5]byte
	putLength(field[:], int(n))
	if field != [5]byte{0, 0, 0, 0, 1} {
		t.Errorf("length field = %x", field)
	}
}

func TestBitLengthLimits(t *testing.T) {
	t.Parallel()
	const maxBytes = math.MaxInt/8 + 1
	for offset := range 7 {
		bits := math.MaxInt - offset
		if got := bytesForBits(bits); got != maxBytes {
			t.Errorf("bytesForBits(%d) = %d, want %d", bits, got, maxBytes)
		}
	}
	for _, n := range []int{16, 32, 64} {
		block := make([]byte, n)
		block[n-1] = 1
		if got, ok := lastOne(block, maxBytes-n); !ok || got != math.MaxInt {
			t.Errorf("last marker at MaxInt, block %d: got %d, %v", n, got, ok)
		}
		block[n-1] = 0
		block[n/2-1] = 1
		if got, ok := lastOne(block, maxBytes-n/2); !ok || got != math.MaxInt {
			t.Errorf("KW-p at MaxInt, block %d: got %d, %v", n, got, ok)
		}
		block[n/2] = 0x80
		if _, ok := lastOne(block, maxBytes-n/2); ok {
			t.Errorf("KW-p accepted MaxInt+1 bits, block %d", n)
		}
		clear(block)
		block[0] = 0x40
		if _, ok := lastOne(block, 2*maxBytes); ok {
			t.Errorf("accepted wrapped bit position 1, block %d", n)
		}
	}
}
