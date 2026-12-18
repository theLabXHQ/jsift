package scan

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/md5"
	"encoding/base64"
	"strings"
	"unicode/utf8"

	"github.com/theLabXHQ/jsift/core/detect"
	"github.com/theLabXHQ/jsift/core/jsstr"
)

// CryptoJS.AES.encrypt(text, passphrase) gives base64("Salted__" + salt +
// ciphertext), key and IV from OpenSSL's EVP_BytesToKey (MD5, one round),
// AES-256-CBC. Apps ship the blob and the passphrase in the same bundle to
// "hide" a credential; a 2026 study of production web apps found 19% of
// leaked credentials stored this way. jsift decrypts with passphrases found
// in the same source and scans the plaintext.

const cryptoJSPrefix = "U2FsdGVkX1" // base64 of "Salted__"

const (
	maxCryptoBlobs = 32
	maxPassphrases = 64
)

// decryptCryptoJS scans the plaintext of CryptoJS blobs in strs.
func (s *scanner) decryptCryptoJS(strs []jsstr.Str) {
	var blobs []jsstr.Str
	for _, st := range strs {
		if strings.HasPrefix(st.Value, cryptoJSPrefix) && len(st.Value) >= 44 && len(blobs) < maxCryptoBlobs {
			blobs = append(blobs, st)
		}
	}
	if len(blobs) == 0 {
		return
	}
	pass := passphrases(strs)
	for _, b := range blobs {
		raw, err := base64.StdEncoding.DecodeString(b.Value)
		if err != nil || len(raw) < 32 || (len(raw)-16)%aes.BlockSize != 0 {
			continue
		}
		for _, p := range pass {
			plain, ok := cryptoJSDecrypt(raw, p)
			if !ok {
				continue
			}
			ds := b
			ds.Value = plain
			ds.Chain = append(append([]string(nil), b.Chain...), "cryptojs-aes")
			in := detect.Input{Value: ds.Value, Key: ds.Key, Path: ds.Path, Call: ds.Call}
			s.runDetectors(in, &ds)
			s.nested(ds, 1)
			s.decodePass(ds, 1)
			break
		}
	}
}

// passphrases: candidate keys from the same source — arguments of
// encrypt/decrypt calls first, then values under key/secret/pass names,
// then other short literals.
func passphrases(strs []jsstr.Str) []string {
	seen := map[string]bool{}
	var first, second, rest []string
	add := func(list *[]string, v string) {
		if v == "" || len(v) > 256 || seen[v] || strings.HasPrefix(v, cryptoJSPrefix) {
			return
		}
		seen[v] = true
		*list = append(*list, v)
	}
	for _, st := range strs {
		c := strings.ToLower(st.Call)
		k := strings.ToLower(st.Key)
		switch {
		case strings.Contains(c, "decrypt") || strings.Contains(c, "encrypt") || strings.Contains(c, "aes"):
			add(&first, st.Value)
		case strings.Contains(k, "key") || strings.Contains(k, "secret") || strings.Contains(k, "pass") || strings.Contains(k, "salt") || strings.Contains(k, "cipher"):
			add(&second, st.Value)
		case len(st.Value) >= 4 && len(st.Value) <= 64 && !strings.ContainsAny(st.Value, " \n"):
			add(&rest, st.Value)
		}
	}
	out := append(first, second...)
	out = append(out, rest...)
	if len(out) > maxPassphrases {
		out = out[:maxPassphrases]
	}
	return out
}

// cryptoJSDecrypt decrypts an OpenSSL-salted blob with a passphrase. It
// succeeds only with valid PKCS#7 padding and printable UTF-8 plaintext.
func cryptoJSDecrypt(raw []byte, pass string) (string, bool) {
	if string(raw[:8]) != "Salted__" {
		return "", false
	}
	salt, ct := raw[8:16], raw[16:]
	key, iv := evpBytesToKey([]byte(pass), salt, 32, 16)
	blk, err := aes.NewCipher(key)
	if err != nil {
		return "", false
	}
	out := make([]byte, len(ct))
	cipher.NewCBCDecrypter(blk, iv).CryptBlocks(out, ct)
	n := int(out[len(out)-1])
	if n == 0 || n > aes.BlockSize || n > len(out) {
		return "", false
	}
	for _, c := range out[len(out)-n:] {
		if int(c) != n {
			return "", false
		}
	}
	plain := out[:len(out)-n]
	if len(plain) == 0 || !utf8.Valid(plain) {
		return "", false
	}
	for _, c := range string(plain) {
		if c < 0x20 && c != '\n' && c != '\r' && c != '\t' {
			return "", false
		}
	}
	return string(plain), true
}

func evpBytesToKey(pass, salt []byte, keyLen, ivLen int) ([]byte, []byte) {
	var out, prev []byte
	for len(out) < keyLen+ivLen {
		h := md5.New()
		h.Write(prev)
		h.Write(pass)
		h.Write(salt)
		prev = h.Sum(nil)
		out = append(out, prev...)
	}
	return out[:keyLen], out[keyLen : keyLen+ivLen]
}
