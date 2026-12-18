package detect

// Companion values for two-part checks: the pattern for
// the second part (application ID, secret, user) of each provider, found
// next to the provider's name in the same source (facts about each
// format; no code was copied).
var pairSpecs = []struct {
	id   string
	kws  []string
	body string // the first group is the value
}{
	{"adzuna-key", []string{"adzuna"}, `\b([a-z0-9]{8})\b`},
	{"aeroworkflow-key", []string{"aeroworkflow"}, `\b([0-9]{1,})\b`},
	{"agora-key", []string{"agora", "secret"}, `\b([a-z0-9]{32})\b`},
	{"azuredevopspersonalaccesstoken-key", []string{"azure"}, `\b([0-9a-zA-Z][0-9a-zA-Z-]{5,48}[0-9a-zA-Z])\b`},
	{"censys-key", []string{"censys"}, `\b([a-z0-9-]{36})\b`},
	{"clockworksms-key", []string{"clockwork", "textanywhere"}, `\b([0-9a-zA-Z]{24})\b`},
	{"companyhub-key", []string{"companyhub"}, `\b([a-zA-Z0-9$%^=-]{4,32})\b`},
	{"copper-key", []string{"copper"}, `\b([a-z0-9]{4,25}@[a-zA-Z0-9]{2,12}.[a-zA-Z0-9]{2,6})\b`},
	{"demio-key", []string{"demio"}, `\b([a-z0-9A-Z]{10,20})\b`},
	{"dnscheck-key", []string{"dnscheck"}, `\b([a-z0-9A-Z-]{36})\b`},
	{"edamam-key", []string{"edamam"}, `\b([0-9a-z]{8})\b`},
	{"foursquare-key", []string{"foursquare"}, `\b([0-9A-Z]{48})\b`},
	{"hypertrack-acc-key", []string{"hypertrack"}, `\b([0-9a-zA-Z\_\-]{27})\b`},
	{"nexmoapikey-key", []string{"nexmo"}, `\b([A-Za-z0-9_-]{16})\b`},
	{"onepagecrm-key", []string{"onepagecrm"}, `\b([a-z0-9]{24})\b`},
	{"plivo-key", []string{"plivo"}, `\b([A-Z]{20})\b`},
	{"revampcrm-key", []string{"revamp"}, `\b([a-zA-Z0-9.-@]{25,30})\b`},
	{"runrunit-key", []string{"runrunit"}, `\b([0-9A-Za-z]{18,20})\b`},
	{"shutterstock-key", []string{"shutterstock"}, `\b([0-9a-zA-Z]{16})\b`},
	{"siteleaf-key", []string{"siteleaf"}, `\b([0-9Aa-z]{32})\b`},
	{"smartystreets-key", []string{"smartystreets"}, `\b([a-z0-9-]{36})\b`},
	{"smooch-key", []string{"smooch"}, `\b([0-9a-zA-Z_-]{86})\b`},
	{"swell-key", []string{"swell"}, `\b([a-zA-Z0-9]{6,24})\b`},
	{"teamgate-key", []string{"teamgate"}, `\b([a-zA-Z0-9]{80})\b`},
	{"textmagic-key", []string{"textmagic"}, `\b([0-9A-Za-z]{1,25})\b`},
	{"tokeet-key", []string{"tokeet"}, `\b([0-9]{10}.[0-9]{4})\b`},
	{"trelloapikey-key", []string{"trello"}, `\b([a-zA-Z-0-9]{64})\b`},
	{"uploadcare-key", []string{"uploadcare"}, `\b([a-z0-9]{20})\b`},
}
