package kupyna

import (
	"encoding/hex"
	"strings"
	"testing"
)

// DSTU 7564:2014, annex Б (permutations and hashing) and В.5 (MAC).

func TestDSTU7564Permutations(t *testing.T) {
	for _, tt := range []struct {
		name    string
		size    int
		permute func([][8]byte, int)
		want    string
	}{
		{"T⊕-512", Size256, permuteP,
			"20A066016C8DAA5AA2ACA450D21F2796FBDC2E0CC452AF0AAF67E27A0755CB32" +
				"718C2C7909201D3E7A3F256234C80B70D51AE3936DB26CF56E1F1BA8A0A7E1C0"},
		{"T+-512", Size256, permuteQ,
			"2D6F3A8E12F162AEC3F76E0402575068671824EF72FEA1CD7D71FD4D8E6A27A1" +
				"0C2BA7EBF31C277F91DD384731025A8DF3013049279CF47251B2434F2632F00A"},
		{"T⊕-1024", Size512, permuteP,
			"604B9DCF7EAA578594D183EEF2DD97A32C111C8170C0A5086A08C9E428811132" +
				"31BEC7B71D0EE31DE8363B4AA6AF890BDEEE5C96663A44383A40093060E76515" +
				"2DEBECD25B8342C4EF4E750FC3F4814FA9E1D11FE7F6F8CF3272E7E1614F91AD" +
				"6F01F728D8DBBE1F2AC197771E378F8DD7D131327BF1A943A955F1F7C832ADF3"},
		{"T+-1024", Size512, permuteQ,
			"36575D993036AFDEB2654C1E13660A9D4F0E105CA2336F2BB3690045259A1A9D" +
				"3F248507C342A70B42F74981ECE46DD05E1D309F774E1ED213247CC821461673" +
				"C7419AE12B9361F32C7538C15909B197E20F9E09DD28CDD4D7C234DBDB479318" +
				"A258A7180B1833178A20FCFE05A6064FD7B1EA9607995E98D90D2D55DCF72F5F"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			d := newDigest(tt.size)
			state := d.state[:d.columns]
			for i, b := range sequence(d.BlockSize()) {
				state[i/8][i%8] = b
			}
			tt.permute(state, d.rounds)
			var out []byte
			for _, column := range state {
				out = append(out, column[:]...)
			}
			if got := strings.ToUpper(hex.EncodeToString(out)); got != tt.want {
				t.Errorf("output = %s, want %s", got, tt.want)
			}
		})
	}
}

// The byte-oriented API cannot express these messages. Use the 128-byte
// "padded" inputs from annex Б, including the delimiter and bit length.
func TestDSTU7564BitMessages(t *testing.T) {
	p1 := [128]byte{0xC0, 116: 1}
	p33 := [128]byte{0, 0, 0xFF, 0, 0x40, 116: 0x21}
	p510 := [128]byte{63: 0x3E, 116: 0xFE, 117: 0x01}
	copy(p510[:], sequence(63))
	p655 := [128]byte{116: 0x8F, 117: 0x02}
	copy(p655[:], sequence(82))

	for _, tt := range []struct {
		name   string
		size   int
		padded [128]byte
		want   string
	}{
		{"256 N=510", Size256, p510, "875C0023DAA0C077809FDD6A9672B49E03903BFF98EBE48740AE998C7BE3851E"},
		{"256 N=655", Size256, p655, "4237D7DE1A00C4CC8037EDE9C54BA60D1C705CD1495DE19E5245BF3509DB59CE"},
		{"384 N=1", Size384, p1, "801BA7ACEFFF771FC331690512D432EF031829EDF1705B487D90B8A333C29868F586B377BE9C92F08D63F79277C82221"},
		{"384 N=33", Size384, p33, "B0331847CB0F28E0A7ECCBDF72386F492B8A07BD6AE6B4AF8C279F1C1E8D771CD033917FCDFD22EB20A0C4F663C3611D"},
		{"512 N=510", Size512, p510, "2F3BBAC98E8771D6E3B8AA30153ABC4D0C2985E91DA1B5568FD1BDD705CCAB7EE8D95D2FC98BFA5322A241E09C896B58284C83F2488CF943E4B3DE43E05F0DEA"},
		{"512 N=655", Size512, p655, "01B7BDA1DBA77D7379F53C2A498A390DE5E688A12BC75FEE9E010CB6FEBED3B9C7023931C74A7B55168A15047D5E2CB78A8B5CA2F75E05E80CA398030E02C7AA"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			d := newDigest(tt.size)
			_, _ = d.Write(tt.padded[:])
			// Apply the output transformation directly to avoid padding twice.
			p := d.state
			permuteP(p[:d.columns], d.rounds)
			out := make([]byte, tt.size)
			for i := range out {
				j := d.BlockSize() - tt.size + i
				out[i] = d.state[j/8][j%8] ^ p[j/8][j%8]
			}
			if got := strings.ToUpper(hex.EncodeToString(out)); got != tt.want {
				t.Errorf("hash = %s, want %s", got, tt.want)
			}
		})
	}
}

func TestDSTU7564Hash(t *testing.T) {
	for _, tt := range []struct {
		name string
		size int // bytes
		in   []byte
		want string
	}{
		{"256 N=512", 32, sequence(64), "08F4EE6F1BE6903B324C4E27990CB24EF69DD58DBE84813EE0A52F6631239875"},
		{"256 N=1024", 32, sequence(128), "0A9474E645A7D25E255E9E89FFF42EC7EB31349007059284F0B182E452BDA882"},
		{"256 N=2048", 32, sequence(256), "D305A32B963D149DC765F68594505D4077024F836C1BF03806E1624CE176C08F"},
		{"256 N=8", 32, []byte{0xFF}, "EA7677CA4526555680441C117982EA14059EA6D0D7124D6ECDB3DEEC49E890F4"},
		{"256 N=760", 32, sequence(95), "1075C8B0CB910F116BDA5FA1F19C29CF8ECC75CAFF7208BA2994B68FC56E8D16"},
		{"256 N=0", 32, nil, "CD5101D1CCDF0D1D1F4ADA56E888CD724CA1A0838A3521E7131D4FB78D0F5EB6"},
		{"48 N=512", 6, sequence(64), "2F6631239875"},
		{"512 N=512", 64, sequence(64), "3813E2109118CDFB5A6D5E72F7208DCCC80A2DFB3AFDFB02F46992B5EDBE536B3560DD1D7E29C6F53978AF58B444E37BA685C0DD910533BA5D78EFFFC13DE62A"},
		{"512 N=1024", 64, sequence(128), "76ED1AC28B1D0143013FFA87213B4090B356441263C13E03FA060A8CADA32B979635657F256B15D5FCA4A174DE029F0B1B4387C878FCC1C00E8705D783FD7FFE"},
		{"512 N=2048", 64, sequence(256), "0DD03D7350C409CB3C29C25893A0724F6B133FA8B9EB90A64D1A8FA93B56556611EB187D715A956B107E3BFC76482298133A9CE8CBC0BD5E1436A5B197284F7E"},
		{"512 N=8", 64, []byte{0xFF}, "871B18CF754B72740307A97B449ABEB32B64444CC0D5A4D65830AE5456837A72D8458F12C8F06C98C616ABE11897F86263B5CB77C420FB375374BEC52B6D0292"},
		{"512 N=1536", 64, sequence(192), "B189BFE987F682F5F167F0D7FA565330E126B6E592B1C55D44299064EF95B1A57F3C2D0ECF17869D1D199EBBD02E8857FB8ADD67A8C31F56CD82C016CF743121"},
		{"512 N=0", 64, nil, "656B2F4CD71462388B64A37043EA55DBE445D452AECD46C3298343314EF04019BCFA3F04265A9857F91BE91FCE197096187CEDA78C9C1C021C294A0689198538"},
		{"304 N=1024", 38, sequence(128), "0A8CADA32B979635657F256B15D5FCA4A174DE029F0B1B4387C878FCC1C00E8705D783FD7FFE"},
		{"384 N=760", 48, sequence(95), "D9021692D84E5175735654846BA751E6D0ED0FAC36DFBC0841287DCB0B5584C75016C3DECC2A6E47C50B2F3811E351B8"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			d := newDigest(tt.size)
			_, _ = d.Write(tt.in)
			if got := strings.ToUpper(hex.EncodeToString(d.Sum(nil))); got != tt.want {
				t.Errorf("Kupyna-%d(%x) = %s, want %s", 8*tt.size, tt.in, got, tt.want)
			}
		})
	}
}

func descending(n int) []byte {
	b := sequence(n)
	for i, j := 0, n-1; i < j; i, j = i+1, j-1 {
		b[i], b[j] = b[j], b[i]
	}
	return b
}

func TestDSTU7564MAC(t *testing.T) {
	for _, tt := range []struct {
		size int
		want string
	}{
		{Size256, "B60594D56FA79BA210314C72C2495087CCD0A99FC04ACFE2A39EF669925D98EE"},
		{Size384, "BEBFD8D730336F043ABACB41829E79A4D320AEDDD8D14024D5B805DA70C396FA295C281A38B30AE728A304B3F5AE490E"},
		{Size512, "F270043C06A5C37E65D9D791C5FBFB966E5EE709F8F54019C9A55B76CA40B70100579F269CEC24E347A9D864614CF3ABBF6610742E4DB3BD2ABC000387C49D24"},
	} {
		key, msg := descending(tt.size), sequence(31)
		m, err := NewMAC(key, tt.size)
		if err != nil {
			t.Fatalf("NewMAC(%x, %d) error = %v", key, tt.size, err)
		}
		_, _ = m.Write(msg)
		if got := strings.ToUpper(hex.EncodeToString(m.Sum(nil))); got != tt.want {
			t.Errorf("Kupyna-%d MAC(%x, %x) = %s, want %s", 8*tt.size, key, msg, got, tt.want)
		}
	}
}

// The length field is 96 bits: a message of 2^61 bytes is 2^64 bits, which
// sets bit 64, the lowest bit of byte 8 of the field.
func TestPaddingLength96(t *testing.T) {
	got := padding(1<<61, 64)
	field := hex.EncodeToString(got[len(got)-12:])
	if want := "000000000000000001000000"; field != want {
		t.Errorf("padding(1<<61, 64) length field = %s, want %s", field, want)
	}
}
