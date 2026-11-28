package wg

import (
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/sha256"
)

// GeneratePQKeyPair768 generates an ML-KEM-768 decapsulation key for Post-Quantum hybrid PSK exchange.
func GeneratePQKeyPair768() (*mlkem.DecapsulationKey768, error) {
	return mlkem.GenerateKey768()
}

// EncapsulatePQ768 encapsulates a 32-byte post-quantum shared secret to a peer's ML-KEM-768 public key.
func EncapsulatePQ768(ekBytes []byte) (sharedSecret, ciphertext []byte, err error) {
	ek, err := mlkem.NewEncapsulationKey768(ekBytes)
	if err != nil {
		return nil, nil, err
	}
	shared, ct := ek.Encapsulate()
	return shared, ct, nil
}

// DecapsulatePQ768 recovers the 32-byte post-quantum shared secret using the local ML-KEM-768 private key.
func DecapsulatePQ768(dk *mlkem.DecapsulationKey768, ciphertext []byte) ([]byte, error) {
	return dk.Decapsulate(ciphertext)
}

// HybridPSK mixes a classical 32-byte PSK (or zero key) with an ML-KEM-768 shared secret
// using HKDF-SHA256 to derive a quantum-resistant WireGuard PresharedKey.
func HybridPSK(classicPSK, pqShared []byte) ([32]byte, error) {
	var out [32]byte
	ikm := make([]byte, 0, len(classicPSK)+len(pqShared))
	ikm = append(ikm, classicPSK...)
	ikm = append(ikm, pqShared...)
	b, err := hkdf.Key(sha256.New, ikm, []byte("azx-wg-pq-psk-v1"), "wireguard-hybrid-psk", 32)
	if err != nil {
		return out, err
	}
	copy(out[:], b)
	return out, nil
}
