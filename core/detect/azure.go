package detect

import (
	"encoding/base64"
	"encoding/binary"
	"math/bits"
	"regexp"
	"strings"
)

// Microsoft "identifiable" secrets carry a Marvin32 checksum keyed by a
// per-service seed (algorithm and test vectors from
// microsoft/security-utilities). A passing checksum is
// near-certain evidence of a real key, so these detectors need no context.

func marvinBlock(p0, p1 uint32) (uint32, uint32) {
	p1 ^= p0
	p0 = bits.RotateLeft32(p0, 20)
	p0 += p1
	p1 = bits.RotateLeft32(p1, 9)
	p1 ^= p0
	p0 = bits.RotateLeft32(p0, 27)
	p0 += p1
	p1 = bits.RotateLeft32(p1, 19)
	return p0, p1
}

// marvin32 is Microsoft's seeded Marvin hash folded to 32 bits.
func marvin32(data []byte, seed uint64) uint32 {
	p0, p1 := uint32(seed), uint32(seed>>32)
	n := len(data) &^ 3
	for i := 0; i < n; i += 4 {
		p0 += binary.LittleEndian.Uint32(data[i:])
		p0, p1 = marvinBlock(p0, p1)
	}
	var fin uint32
	switch r := data[n:]; len(r) {
	case 0:
		fin = 0x80
	case 1:
		fin = 0x8000 | uint32(r[0])
	case 2:
		fin = 0x800000 | uint32(r[1])<<8 | uint32(r[0])
	case 3:
		fin = 0x80000000 | uint32(r[2])<<16 | uint32(r[1])<<8 | uint32(r[0])
	}
	p0 += fin
	p0, p1 = marvinBlock(p0, p1)
	p0, p1 = marvinBlock(p0, p1)
	return p1 ^ p0
}

func seed(s string) uint64 { return binary.BigEndian.Uint64([]byte(s)) }

// azureSeeds: signature -> service name and checksum seeds.
var azureSeeds = map[string]struct {
	service string
	seeds   []uint64
}{
	"+ASt": {"Azure Storage account key", []uint64{seed("Default0")}},
	"AzSe": {"Azure Cognitive Search key", []uint64{seed("Query000"), seed("PAdmin00")}},
	"ACDb": {"Azure Cosmos DB key", []uint64{0x537973416c6c3030, 0x5265736f75723030, 0x4d617374524f3030, 0x53797374524f3030, 0x456e637279703030, 0x4d61737452573030, 0x5379737452573030}},
	"APIM": {"Azure API Management key", []uint64{0x54656e616e743030, 0x496f544875623030, 0x4761746577793030, 0x4769744b65793030}},
	"AIoT": {"Azure IoT Hub key", []uint64{0x496f544875623030, 0x4470734b65793030, 0x4465766963653030}},
	"+ASb": {"Azure Service Bus key", []uint64{seed("Send0000"), 0x4d616e6167653030, 0x4c697374656e3030, 0x53797374656d3030}},
	"+AEh": {"Azure Event Hubs key", []uint64{seed("Send0000"), 0x4d616e6167653030, 0x4c697374656e3030, 0x53797374656d3030}},
	"+ARm": {"Azure Relay key", []uint64{seed("Send0000"), 0x4d616e6167653030, 0x4c697374656e3030}},
	"AzFu": {"Azure Functions key", []uint64{0x4d61737465723030, 0x53797374656d3030, 0x46756e6374693030}},
	"+ABa": {"Azure Batch key", []uint64{0x4162416363743030}},
	"+AMC": {"Azure ML (classic) key", []uint64{0x436c617373696330}},
	"+ACR": {"Azure Container Registry key", []uint64{0x41435244666c7430}},
	"AzCa": {"Azure Cache for Redis key", []uint64{0x4163636573733030}},
	"+SQL": {"Azure SQL key", []uint64{0x5573725077643030}},
}

func decodeAnyB64(s string) ([]byte, error) {
	s = strings.NewReplacer("-", "+", "_", "/").Replace(strings.TrimRight(s, "="))
	return base64.RawStdEncoding.DecodeString(s)
}

// azureIdentifiable reports the service when key is an identifiable key
// with a valid checksum.
func azureIdentifiable(key string) (string, bool) {
	k := strings.TrimRight(key, "=")
	if len(k) < 16 {
		return "", false
	}
	sig := k[len(k)-10 : len(k)-6]
	e, ok := azureSeeds[sig]
	if !ok {
		return "", false
	}
	b, err := decodeAnyB64(key)
	if err != nil || len(b) < 8 {
		return "", false
	}
	got := binary.LittleEndian.Uint32(b[len(b)-4:])
	for _, s := range e.seeds {
		if marvin32(b[:len(b)-4], s) == got {
			return e.service, true
		}
	}
	return "", false
}

var azureIdentRe = regexp.MustCompile(`(?:^|[^A-Za-z0-9+/_\-])([A-Za-z0-9+/_\-]{20,90}(?:\+ASt|AzSe|ACDb|APIM|AIoT|\+ASb|\+AEh|\+ARm|AzFu|\+ABa|\+AMC|\+ACR|AzCa|\+SQL)[A-Za-z0-9+/_\-]{6}={0,2})`)

func azureIdentMatch(in Input) []Span {
	var out []Span
	for _, m := range azureIdentRe.FindAllStringSubmatchIndex(in.Value, -1) {
		v := in.Value[m[2]:m[3]]
		svc, ok := azureIdentifiable(v)
		if ok {
			out = append(out, Span{Start: m[2], End: m[3], Secret: v, Extra: map[string]string{"service": svc}})
			continue
		}
		// the signature sits where an identifiable key carries it, but
		// the Marvin32 checksum over the key bytes does not match. Azure
		// writes that checksum into every one of these keys, so the value
		// cannot be a working key; it is listed with the reason, as a
		// failed checksum is everywhere else.
		sig := strings.TrimRight(v, "=")
		if len(sig) < 16 {
			continue
		}
		if e, known := azureSeeds[sig[len(sig)-10:len(sig)-6]]; known {
			out = append(out, Span{Start: m[2], End: m[3], Secret: v,
				Extra:   map[string]string{"service": e.service},
				Dropped: "carries the signature of an " + e.service + ", but its Marvin32 checksum does not match: a truncated, edited or made-up key"})
		}
	}
	return out
}

const aadAlphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890.-_~"

func encodeFixed(n uint64, alpha string, width int) string {
	buf := make([]byte, 0, 16)
	base := uint64(len(alpha))
	for n > 0 {
		buf = append(buf, alpha[n%base])
		n /= base
	}
	for len(buf) < width {
		buf = append(buf, alpha[0])
	}
	for i, j := 0, len(buf)-1; i < j; i, j = i+1, j-1 {
		buf[i], buf[j] = buf[j], buf[i]
	}
	return string(buf)
}

// aadSecretChecksum: Entra ID client secrets with "8Q~" end in a Marvin32
// checksum (3 chars). "7Q~" and other versions carry none.
func aadSecretChecksum(s string) bool {
	if len(s) < 10 || s[3:6] != "8Q~" {
		return true
	}
	c := marvin32([]byte(s[:len(s)-3]), 0x4161645077643030)
	return encodeFixed(uint64(c), aadAlphabet, 6)[:3] == s[len(s)-3:]
}

// withAADChecksum completes an 8Q~ secret body (37 chars) for examples.
func withAADChecksum(body string) string {
	c := marvin32([]byte(body), 0x4161645077643030)
	return body + encodeFixed(uint64(c), aadAlphabet, 6)[:3]
}

func init() {
	Register(&Detector{
		ID: "azure-identifiable-key", Name: "Azure identifiable key (checksum verified)", Kind: Secret, Severity: Critical,
		Keywords: []string{"+ast", "azse", "acdb", "apim", "aiot", "+asb", "+aeh", "+arm", "azfu", "+aba", "+amc", "+acr", "azca", "+sql"},
		Match:    azureIdentMatch,
		Redact:   [2]int{4, 4},
		Source:   "https://github.com/microsoft/security-utilities/blob/main/docs/IdentifiableSecrets.md",
		Examples: []Example{{`var k="` + exAzureStorage + `"`, exAzureStorage}},
		NotMatch: []string{strings.Repeat("a", 76) + "+ASt5mnDaw=="},
	})
}

// exAzureStorage: a checksum-valid storage key built from fake bytes.
var exAzureStorage = azureExample(fake(902, 76, aB62), "+ASt", seed("Default0"))

// azureExample builds an identifiable key: 76 base64 chars (57 bytes),
// the signature (3 bytes), and the Marvin32 checksum of those 60 bytes.
func azureExample(body76, sig string, sd uint64) string {
	b, err := base64.StdEncoding.DecodeString(body76 + sig)
	if err != nil {
		panic(err)
	}
	var ck [4]byte
	binary.LittleEndian.PutUint32(ck[:], marvin32(b, sd))
	return base64.StdEncoding.EncodeToString(append(b, ck[:]...))
}

// Common Annotated Security Keys (CASK, 84 chars): Azure OpenAI, AI
// Services/Cognitive, Event Grid, Maps, Communication Services, App
// Configuration keys and Azure DevOps PATs issued since 2024. The layout
// is fixed: 52 random chars, "JQQJ9", the key kind (9/D/H), a year and a
// month char, platform and provider fields, a 4-char provider signature
// (AZDO, ACOG, AZEG, ...) and a 4-char checksum. The structure alone is
// distinctive; the checksum is not checked (no verified test vector).
func init() {
	Register(p3{id: "azure-cask-key", name: "Azure annotated security key (Azure OpenAI, AI Services, DevOps PAT)", kind: Secret, sev: Critical,
		kw:   []string{"jqqj9"},
		core: `[A-Za-z0-9]{52}JQQJ9[9DH][A-Za-z0-9][A-L][A-Za-z0-9]{16}[A-Za-z][A-Za-z0-9]{7}(?:[A-Za-z0-9]{2}==)?`, check: tokenBody,
		ex:  fake(903, 52, aB62) + "JQQJ99AEACOG" + fake(904, 12, aB62) + "ACOG" + fake(905, 4, aB62),
		src: "https://github.com/microsoft/security-utilities/blob/main/src/Microsoft.Security.Utilities.Core/IdentifiableSecrets.cs"}.build())
}
