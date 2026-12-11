package client

import (
	"slices"

	"golang.org/x/crypto/ssh"
)

// hostKeyOrder is the preference for hosts without stored trust. It is the
// order paramiko used, so first contacts store the same key type as before.
// ssh-mldsa44-ed25519 comes last, as in OpenSSH 10.6, so a server that also
// has a classical host key keeps presenting that one; the trust store
// leaves it out for hosts without a trusted key of that type. Certificates
// and the pure ML-DSA algorithms of x/crypto, which only Go implements, are
// left out.
var hostKeyOrder = []string{
	ssh.KeyAlgoED25519,
	ssh.KeyAlgoECDSA256, ssh.KeyAlgoECDSA384, ssh.KeyAlgoECDSA521,
	ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256,
	ssh.KeyAlgoMLDSA44Ed25519,
}

// legacyAlgorithms are offered only for a hop with the legacy setting: an
// opt-in per host on new installations, the setting the migration writes
// for existing ones. They are appended, so they have the lowest
// priority and a server that supports anything better gets that.
// diffie-hellman-group1-sha1, DSA, aes192-cbc, aes256-cbc and hmac-md5 are
// never offered (x/crypto has no CBC beyond aes128 and no MD5).
var legacyAlgorithms = ssh.Algorithms{
	KeyExchanges: []string{ssh.InsecureKeyExchangeDH14SHA1, ssh.InsecureKeyExchangeDHGEXSHA1},
	Ciphers:      []string{ssh.InsecureCipherAES128CBC, ssh.InsecureCipherTripleDESCBC},
	MACs:         []string{ssh.HMACSHA1},
	HostKeys:     []string{ssh.KeyAlgoRSA},
}

// Algorithms is the negotiation set for one hop. The package defaults of
// x/crypto/ssh still contain SHA-1 key exchange, ssh-rsa host keys and
// hmac-sha1-96, so the lists are always set explicitly.
func Algorithms(legacy bool) ssh.Algorithms {
	return hopAlgorithms(legacy, false)
}

// hopAlgorithms is Algorithms for a hop that may require a post-quantum
// key exchange. The requirement replaces the key exchange list after the
// legacy additions, so the legacy setting never brings a classical
// exchange back; its ciphers, MACs and host key stay offered.
func hopAlgorithms(legacy, requirePostQuantum bool) ssh.Algorithms {
	a := ssh.SupportedAlgorithms()
	a.HostKeys = slices.Clone(hostKeyOrder)
	a.MACs = slices.DeleteFunc(a.MACs, func(m string) bool { return slices.Contains(legacyAlgorithms.MACs, m) })
	if legacy {
		a.MACs = append(a.MACs, legacyAlgorithms.MACs...)
		a.KeyExchanges = append(a.KeyExchanges, legacyAlgorithms.KeyExchanges...)
		a.Ciphers = append(a.Ciphers, legacyAlgorithms.Ciphers...)
		a.HostKeys = append(a.HostKeys, legacyAlgorithms.HostKeys...)
	}
	if requirePostQuantum {
		a.KeyExchanges = slices.Clone(postQuantumKeyExchanges)
	}
	return a
}

// postQuantumKeyExchanges are the hybrid key exchange methods that combine a
// post-quantum KEM with a classical exchange. A session key agreed with one
// of them stays secret even if the classical part is broken later.
var postQuantumKeyExchanges = []string{ssh.KeyExchangeMLKEM768X25519}

// PostQuantum reports whether kex is a hybrid post-quantum key exchange.
func PostQuantum(kex string) bool { return slices.Contains(postQuantumKeyExchanges, kex) }
