package vault

import (
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"math/bits"
	"strings"

	"golang.org/x/crypto/cryptobyte"
	cbasn1 "golang.org/x/crypto/cryptobyte/asn1"
)

// maxUnreadRSADER bounds the DER of an RSA key whose structure this
// reader does not follow. It is the size of the largest key within the
// bounds without CRT values (a modulus and d of 16384 bits, factors of
// 8192 bits, a 24-bit exponent); with CRT values a key takes half as much
// again, so a larger bound would admit a modulus well above maxRSABits.
const maxUnreadRSADER = 6177

var oidRSAEncryption = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 1}

// rsaModulusFits reports whether an RSA key in a PEM block has a modulus
// within maxRSABits, reading only the DER structure. crypto/x509 checks
// the whole key before WebSSH sees it, and that check costs seconds for
// a modulus far above the bound (about 77 s at 80000 bits, which fits in
// MaxKeyBytes), so the size is looked at first. Other blocks pass: the
// OpenSSH form is bounded by x/crypto/ssh before its check, and the
// other key families cost little.
func rsaModulusFits(block *pem.Block, passphrase []byte) bool {
	if encryptedPEM(block) {
		return decryptedModulusFits(block, passphrase)
	}
	switch block.Type {
	case "RSA PRIVATE KEY":
		return pkcs1ModulusFits(block.Bytes)
	case "PRIVATE KEY":
		return pkcs8ModulusFits(block.Bytes)
	}
	return true
}

// encryptedPEM is the test x/crypto/ssh applies (RFC 1421, Proc-Type):
// a block it treats as encrypted is parsed only after decryption, any
// other block as it stands, whatever its other headers say.
func encryptedPEM(block *pem.Block) bool {
	return strings.Contains(block.Headers["Proc-Type"], "ENCRYPTED")
}

// decryptedModulusFits reads the modulus of a passphrase-protected PKCS#1
// key (legacy PEM encryption) as the parser sees it after decryption.
// Without a passphrase, or when decryption fails, the parser stops before
// it checks a key, and it parses no other encrypted type that costs
// more than a little. A wrong passphrase can decrypt to noise; the parser
// refuses that as a wrong passphrase, so it is left to the parser rather
// than refused here as an invalid key.
func decryptedModulusFits(block *pem.Block, passphrase []byte) bool {
	if block.Type != "RSA PRIVATE KEY" || len(passphrase) == 0 {
		return true
	}
	//lint:ignore SA1019 x/crypto/ssh decrypts legacy PEM keys with this function; the bound has to read what the parser reads.
	der, err := x509.DecryptPEMBlock(block, passphrase)
	if err != nil {
		return true
	}
	defer clear(der)
	bits, ok := pkcs1ModulusBits(der)
	return !ok || bits <= maxRSABits
}

// pkcs8ModulusFits reads PrivateKeyInfo (RFC 5208) and, for an RSA key,
// the PKCS#1 key inside it.
func pkcs8ModulusFits(der []byte) bool {
	in := cryptobyte.String(der)
	var info, alg, key cryptobyte.String
	var oid asn1.ObjectIdentifier
	if !in.ReadASN1(&info, cbasn1.SEQUENCE) || !info.SkipASN1(cbasn1.INTEGER) ||
		!info.ReadASN1(&alg, cbasn1.SEQUENCE) || !alg.ReadASN1ObjectIdentifier(&oid) ||
		!info.ReadASN1(&key, cbasn1.OCTET_STRING) {
		return len(der) <= maxUnreadRSADER
	}
	if !oid.Equal(oidRSAEncryption) {
		return true
	}
	return pkcs1ModulusFits(key)
}

// pkcs1ModulusFits reads the modulus length of RSAPrivateKey (RFC 8017).
func pkcs1ModulusFits(der []byte) bool {
	bits, ok := pkcs1ModulusBits(der)
	if !ok {
		return len(der) <= maxUnreadRSADER
	}
	return bits <= maxRSABits
}

func pkcs1ModulusBits(der []byte) (int, bool) {
	in := cryptobyte.String(der)
	var key, n cryptobyte.String
	if !in.ReadASN1(&key, cbasn1.SEQUENCE) || !key.SkipASN1(cbasn1.INTEGER) || !key.ReadASN1(&n, cbasn1.INTEGER) {
		return 0, false
	}
	for len(n) > 0 && n[0] == 0 {
		n = n[1:]
	}
	if len(n) == 0 {
		return 0, true
	}
	return (len(n)-1)*8 + bits.Len8(n[0]), true
}
