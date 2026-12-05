package vault

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"math/big"
	"testing"
	"time"
)

const testPassphrase = "passphrase"

// slowRSAKey builds a key without CRT values whose d is taken modulo
// (p-1)(q-1) of factors that are not prime: crypto/x509 runs its full
// check on it before it fails, which costs about 2 s at 26800 bits.
func slowRSAKey(t *testing.T, factorBits int) *rsa.PrivateKey {
	t.Helper()
	f := fakeRSAKey(t, factorBits, factorBits, 65537)
	one, p, q := big.NewInt(1), f.Primes[0], f.Primes[1]
	phi := new(big.Int).Mul(new(big.Int).Sub(p, one), new(big.Int).Sub(q, one))
	return &rsa.PrivateKey{N: f.N, E: 65537,
		D: new(big.Int).ModInverse(big.NewInt(65537), phi), Primes: []*big.Int{p, q}}
}

func encryptedPKCS1(t *testing.T, der []byte) []byte {
	t.Helper()
	//lint:ignore SA1019 builds a key in the legacy PEM encryption that uploads still accept
	block, err := x509.EncryptPEMBlock(rand.Reader, "RSA PRIVATE KEY", der, []byte(testPassphrase), x509.PEMCipherAES256)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(block)
}

// A key without CRT values takes 3/8 of the modulus length, so a size
// bound that admits a 16384-bit key with CRT values (about 9.3 KiB) holds
// a modulus of about 26800 bits without them. The modulus of a
// passphrase-protected key is read after decryption, and the encryption
// is recognised by Proc-Type as x/crypto/ssh does: a DEK-Info header alone
// leaves the key in plain text for the parser.
func TestRSAPreflightReadsEveryModulusTheParserChecks(t *testing.T) {
	der := x509.MarshalPKCS1PrivateKey(slowRSAKey(t, 13400))
	if len(der) > 10<<10 {
		t.Fatalf("test key of %d bytes is not below the former bound", len(der))
	}
	dekOnly := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY",
		Headers: map[string]string{"DEK-Info": "AES-256-CBC,00112233445566778899AABBCCDDEEFF"}, Bytes: der})
	for name, in := range map[string][]byte{
		"DEK-Info without Proc-Type": dekOnly,
		"encrypted PKCS#1":           encryptedPKCS1(t, der),
	} {
		for _, pass := range []string{"", testPassphrase} {
			start := time.Now()
			_, err := parseKey(in, []byte(pass))
			if elapsed := time.Since(start); elapsed > 250*time.Millisecond {
				t.Errorf("%s, passphrase %q: refusing took %v", name, pass, elapsed)
			}
			if pass != "" && !errors.Is(err, errKeyInvalid) {
				t.Errorf("%s: upload %v", name, err)
			}
		}
		start := time.Now()
		if _, _, err := signerOf(in); !errors.Is(err, errKeyInvalid) {
			t.Errorf("%s: stored %v", name, err)
		}
		if elapsed := time.Since(start); elapsed > 250*time.Millisecond {
			t.Errorf("%s: refusing the stored key took %v", name, elapsed)
		}
	}
}

// maxUnreadRSADER is the DER of the largest RSA key within the bounds
// without CRT values: a modulus and d of 16384 bits, factors of 8192 bits
// and an exponent of 24 bits.
func TestMaxUnreadRSADERIsTheLargestKeyWithoutCRT(t *testing.T) {
	factor := func() *big.Int {
		n, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), maxRSAPrimeBits))
		if err != nil {
			t.Fatal(err)
		}
		n.SetBit(n, maxRSAPrimeBits-1, 1)
		return n.SetBit(n, maxRSAPrimeBits-2, 1)
	}
	p, q := factor(), factor()
	n := new(big.Int).Mul(p, q)
	k := &rsa.PrivateKey{N: n, E: 1<<maxRSAExponentBits - 1,
		D: new(big.Int).Sub(n, big.NewInt(1)), Primes: []*big.Int{p, q}}
	if n.BitLen() != maxRSABits {
		t.Fatalf("modulus of %d bits", n.BitLen())
	}
	if got := len(x509.MarshalPKCS1PrivateKey(k)); got != maxUnreadRSADER {
		t.Errorf("largest key without CRT values takes %d bytes, bound is %d", got, maxUnreadRSADER)
	}
	unread := make([]byte, maxUnreadRSADER)
	for typ, fits := range map[string]func([]byte) bool{"PKCS#1": pkcs1ModulusFits, "PKCS#8": pkcs8ModulusFits} {
		if !fits(unread) || fits(append(unread, 0)) {
			t.Errorf("%s: an unread structure is not bounded at %d bytes", typ, maxUnreadRSADER)
		}
	}
}

// Keys at the bounds pass the preflight with and without CRT values, in
// plain text and passphrase-protected, and the parser accepts them. The
// factors of the 16384-bit key are not prime: crypto/x509 accepts such a
// key only with its CRT values, so a real key without them, of a size
// that generates quickly, shows that those are accepted too.
func TestRSAPreflightAcceptsKeysAtTheBounds(t *testing.T) {
	full := fakeRSAKey(t, maxRSAPrimeBits, maxRSAPrimeBits, 65537)
	real, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		key   *rsa.PrivateKey
		parse bool
	}{
		"16384 bits with CRT values":    {full, true},
		"16384 bits without CRT values": {&rsa.PrivateKey{PublicKey: full.PublicKey, D: full.D, Primes: full.Primes}, false},
		"2048 bits without CRT values":  {&rsa.PrivateKey{PublicKey: real.PublicKey, D: real.D, Primes: real.Primes}, true},
	} {
		der := x509.MarshalPKCS1PrivateKey(c.key)
		for form, in := range map[string][]byte{
			"PKCS#1":           pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: der}),
			"encrypted PKCS#1": encryptedPKCS1(t, der),
		} {
			block, _ := pem.Decode(in)
			if !rsaModulusFits(block, []byte(testPassphrase)) {
				t.Errorf("%s, %s: refused by the preflight", name, form)
			}
			if !c.parse {
				continue
			}
			if _, err := parseKey(in, []byte(testPassphrase)); err != nil {
				t.Errorf("%s, %s: %v", name, form, err)
			}
		}
	}
}
