package wg

import (
	"bytes"
	"testing"
)

func TestMLKEM768HybridPSK(t *testing.T) {
	dk, err := GeneratePQKeyPair768()
	if err != nil {
		t.Fatal(err)
	}
	ekBytes := dk.EncapsulationKey().Bytes()
	sharedA, ct, err := EncapsulatePQ768(ekBytes)
	if err != nil {
		t.Fatal(err)
	}
	sharedB, err := DecapsulatePQ768(dk, ct)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(sharedA, sharedB) {
		t.Fatal("ML-KEM-768 shared secrets mismatch")
	}
	classic := make([]byte, 32)
	pskA, err := HybridPSK(classic, sharedA)
	if err != nil {
		t.Fatal(err)
	}
	pskB, err := HybridPSK(classic, sharedB)
	if err != nil {
		t.Fatal(err)
	}
	if pskA != pskB {
		t.Fatal("HybridPSK mismatch")
	}
}
