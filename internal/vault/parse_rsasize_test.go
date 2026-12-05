package vault

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"math/big"
	"testing"
	"time"
)

// fakeRSAKey builds an RSA key with factors of the given sizes that pass
// the consistency checks of crypto/rsa without being prime; generating
// real primes of these sizes would take minutes, and only the sizes
// matter here.
func fakeRSAKey(t *testing.T, pBits, qBits int, e int64) *rsa.PrivateKey {
	t.Helper()
	one, exp := big.NewInt(1), big.NewInt(e)
	factor := func(bits int) *big.Int {
		for {
			n, err := rand.Int(rand.Reader, new(big.Int).Lsh(one, uint(bits)))
			if err != nil {
				t.Fatal(err)
			}
			n.SetBit(n, bits-1, 1)
			n.SetBit(n, 0, 1)
			if new(big.Int).GCD(nil, nil, exp, new(big.Int).Sub(n, one)).Cmp(one) == 0 {
				return n
			}
		}
	}
	for {
		p, q := factor(pBits), factor(qBits)
		pm, qm := new(big.Int).Sub(p, one), new(big.Int).Sub(q, one)
		lambda := new(big.Int).Div(new(big.Int).Mul(pm, qm), new(big.Int).GCD(nil, nil, pm, qm))
		d := new(big.Int).ModInverse(exp, lambda)
		qinv := new(big.Int).ModInverse(q, p)
		if d == nil || qinv == nil {
			continue
		}
		k := &rsa.PrivateKey{N: new(big.Int).Mul(p, q), E: int(e), D: d, Primes: []*big.Int{p, q}}
		k.Precomputed.Dp, k.Precomputed.Dq, k.Precomputed.Qinv = new(big.Int).Mod(d, pm), new(big.Int).Mod(d, qm), qinv
		return k
	}
}

// RSA keys above the bounds x/crypto/ssh applies to the OpenSSH form (a
// modulus above 16384 bits, a factor above 8192 bits, an exponent above 24
// bits) are refused in the PEM forms too. Signing with an 80000-bit key
// costs minutes of CPU that no timeout interrupts.
func TestParseRejectsOversizedRSA(t *testing.T) {
	for _, c := range []struct {
		name         string
		pBits, qBits int
		e            int64
	}{
		{"modulus above 16384 bits", 8200, 8200, 65537},
		{"factor above 8192 bits", 8300, 2048, 65537},
		{"exponent above 24 bits", 1024, 1024, 1<<25 + 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			k := fakeRSAKey(t, c.pBits, c.qBits, c.e)
			pkcs8, err := x509.MarshalPKCS8PrivateKey(k)
			if err != nil {
				t.Fatal(err)
			}
			for _, in := range [][]byte{
				pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(k)}),
				pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8}),
			} {
				if len(in) > MaxKeyBytes {
					t.Fatalf("test key of %d bytes is above the upload limit", len(in))
				}
				if _, err := parseKey(in, nil); !errors.Is(err, errKeyInvalid) {
					t.Errorf("upload: %v", err)
				}
				// A key stored before the bound is unusable, not signed with.
				if _, _, err := signerOf(in); !errors.Is(err, errKeyInvalid) {
					t.Errorf("stored key: %v", err)
				}
			}
		})
	}
}

// A modulus far above the bound is refused before crypto/x509 checks the
// key, which for a 30000-bit modulus costs seconds, at upload and for a
// stored key on every connection. The modulus of a passphrase-protected
// PKCS#1 key is read after decryption.
func TestOversizedRSAIsRefusedBeforeTheCheck(t *testing.T) {
	// d taken modulo (p-1)(q-1) of factors that are not prime makes
	// crypto/x509 run its full check (about 3 s here) before it fails.
	f := fakeRSAKey(t, 15000, 15000, 65537)
	one, p, q := big.NewInt(1), f.Primes[0], f.Primes[1]
	phi := new(big.Int).Mul(new(big.Int).Sub(p, one), new(big.Int).Sub(q, one))
	k := &rsa.PrivateKey{N: f.N, E: 65537, D: new(big.Int).ModInverse(big.NewInt(65537), phi),
		Primes: []*big.Int{p, q}}
	pkcs1 := x509.MarshalPKCS1PrivateKey(k)
	// x509.MarshalPKCS8PrivateKey would check the key; wrap it by hand.
	pkcs8, err := asn1.Marshal(struct {
		Version    int
		Algorithm  pkix.AlgorithmIdentifier
		PrivateKey []byte
	}{Algorithm: pkix.AlgorithmIdentifier{Algorithm: oidRSAEncryption, Parameters: asn1.NullRawValue}, PrivateKey: pkcs1})
	if err != nil {
		t.Fatal(err)
	}
	for name, in := range map[string][]byte{
		"PKCS#1":           pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: pkcs1}),
		"PKCS#8":           pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8}),
		"encrypted PKCS#1": encryptedPKCS1(t, pkcs1),
	} {
		if len(in) > MaxKeyBytes {
			t.Fatalf("%s: test key of %d bytes is above the upload limit", name, len(in))
		}
		start := time.Now()
		_, err := parseKey(in, []byte(testPassphrase))
		_, _, stored := signerOf(in)
		if elapsed := time.Since(start); elapsed > 250*time.Millisecond {
			t.Errorf("%s: refusing took %v", name, elapsed)
		}
		if !errors.Is(err, errKeyInvalid) || !errors.Is(stored, errKeyInvalid) {
			t.Errorf("%s: upload %v, stored %v", name, err, stored)
		}
	}
}
