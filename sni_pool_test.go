package cdt

import "testing"

func TestSNIPoolSize(t *testing.T) {
	if len(BuiltinSNI) < 80 {
		t.Fatalf("pool too small: %d", len(BuiltinSNI))
	}
	seen := map[string]bool{}
	for _, d := range BuiltinSNI {
		if seen[d] {
			t.Fatalf("duplicate domain: %s", d)
		}
		seen[d] = true
	}
}

func TestSNIPickDeterministic(t *testing.T) {
	a := PickSNI("secret-one", "", nil)
	b := PickSNI("secret-one", "", nil)
	if a != b {
		t.Fatalf("not deterministic: %s vs %s", a, b)
	}
}

func TestSNIPickVariety(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 64; i++ {
		sec := "install-" + string(rune('a'+i%26)) + "-" + string(rune('a'+i/26))
		seen[PickSNI(sec, "", nil)] = true
	}
	if len(seen) < 16 {
		t.Fatalf("poor variety, only %d distinct", len(seen))
	}
	t.Logf("distinct snis: %d", len(seen))
}

func TestMergeSNIDedup(t *testing.T) {
	out := MergeSNI([]string{"a.com", "B.com"}, []string{"a.com", "c.com"})
	if len(out) != 3 {
		t.Fatalf("want 3 got %d (%v)", len(out), out)
	}
	if out[1] != "b.com" {
		t.Fatalf("not lowercased: %v", out)
	}
}