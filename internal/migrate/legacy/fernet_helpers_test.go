package legacy

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"testing"
	"time"
)

// fernetToken writes a token as Python's cryptography.Fernet does, with the
// key derivation of purpose for userID.
func fernetToken(t *testing.T, p fernetPurpose, secret string, userID int64, plain []byte) string {
	t.Helper()
	raw, err := pbkdf2.Key(sha256.New, p.password(secret, userID), []byte(p.salt), pbkdf2Iterations, 32)
	if err != nil {
		t.Fatal(err)
	}
	block, err := aes.NewCipher(raw[16:])
	if err != nil {
		t.Fatal(err)
	}
	pad := aes.BlockSize - len(plain)%aes.BlockSize
	padded := append(bytes.Clone(plain), bytes.Repeat([]byte{byte(pad)}, pad)...)
	iv := make([]byte, aes.BlockSize)
	_, _ = rand.Read(iv)
	ct := make([]byte, len(padded))
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(ct, padded)
	msg := []byte{0x80}
	msg = binary.BigEndian.AppendUint64(msg, uint64(time.Now().Unix())) // #nosec G115 -- current time
	msg = append(append(msg, iv...), ct...)
	mac := hmac.New(sha256.New, raw[:16])
	mac.Write(msg)
	return base64.URLEncoding.EncodeToString(mac.Sum(msg))
}
