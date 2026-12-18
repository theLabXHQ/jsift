package cli

import "encoding/base64"

// A keystore file carries its private keys in DER, so a strings pass over
// it finds nothing. Java keystores and PKCS#12 bundles are reported from
// their base64 form (that is how they travel through CI variables and
// Kubernetes secrets), so the raw file is handed to the detectors the
// same way: base64 of its first bytes, which is enough for the header and
// the length the detector asks for.

// isKeystore: a JKS/JCEKS magic number, or a DER SEQUENCE whose first
// field is the PKCS#12 version 3 integer (30 82 len len 02 01 03 30).
func isKeystore(b []byte) bool {
	if len(b) < 128 {
		return false
	}
	switch {
	case b[0] == 0xfe && b[1] == 0xed && b[2] == 0xfe && b[3] == 0xed, // JKS
		b[0] == 0xce && b[1] == 0xce && b[2] == 0xce && b[3] == 0xce: // JCEKS
		return b[4] == 0 && b[5] == 0 && b[6] == 0 && (b[7] == 1 || b[7] == 2)
	case b[0] == 0x30 && b[1] == 0x82:
		return b[4] == 0x02 && b[5] == 0x01 && b[6] == 0x03 && b[7] == 0x30
	}
	return false
}

// keystoreB64: base64 of the head of the file, under a name that says
// where it came from.
func keystoreB64(b []byte) string {
	const head = 3 << 10
	if len(b) > head {
		b = b[:head]
	}
	return base64.StdEncoding.EncodeToString(b)
}
