package detect

import "testing"

func TestMagicBytes(t *testing.T) {
	t.Parallel()

	tests := map[string][]byte{
		MagicAge:            []byte("age-encryption.org/v1"),
		MagicGzip:           {0x1f, 0x8b},
		MagicZstd:           {0x28, 0xb5, 0x2f, 0xfd},
		MagicPostgresCustom: {'P', 'G', 'D', 'M', 'P'},
	}
	for got, want := range tests {
		if got != string(want) {
			t.Errorf("magic %q, want %q", got, want)
		}
	}
}
