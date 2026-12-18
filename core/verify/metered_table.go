package verify

// Checks that spend one request of the key's quota (weather, currency,
// geo, search and scraping APIs): run with --verify, like every other
// check. Endpoints are API facts (the providers' documented checks for the same
// providers). Checks run with a control request.
var meteredChecks = []simpleCheck{
	{"aviationstack-key", "aviationstack", "https://api.aviationstack.com/v1/flights?access_key={secret}", []string{}},
	{"commodities-key", "commodities", "https://commodities-api.com/api/latest?access_key={secret}", []string{}},
	{"exchangerateapi-key", "exchangerateapi", "https://v6.exchangerate-api.com/v6/latest/USD", []string{"Authorization", "Bearer {secret}"}},
	{"exchangeratesapi-key", "exchangeratesapi", "https://api.exchangeratesapi.io/v1/latest?access_key={secret}", []string{}},
	{"finage-key", "finage", "https://api.finage.co.uk/symbol-list/crypto?apikey={secret}", []string{"Content-Type", "application/json"}},
	{"fixerio-key", "fixerio", "https://data.fixer.io/api/latest?access_key={secret}", []string{}},
	{"hellosign-key", "hellosign", "https://api.hellosign.com/v3/account", []string{"Authorization", "Basic {b64:{secret}:}"}},
	{"locationiq-key", "locationiq", "https://us1.locationiq.com/v1/reverse.php?key={secret}&lat=-37.870662&lon=144.9803321&format=json", []string{}},
	{"pandascore-key", "pandascore", "https://api.pandascore.co/videogames", []string{"Accept", "application/json", "Authorization", "Bearer {secret}"}},
	{"polygon-key", "polygon", "https://api.polygon.io/v2/reference/locales?apiKey={secret}", []string{}},
	{"rawg-key", "rawg", "https://api.rawg.io/api/platforms?key={secret}", []string{}},
	{"tomorrowio-key", "tomorrowio", "https://api.tomorrow.io/v4/alerts?apikey={secret}", []string{}},
	{"abstract-key", "abstract", "https://exchange-rates.abstractapi.com/v1/live/?api_key={secret}&base=USD", []string{}},
	{"abuseipdb-key", "abuseipdb", "https://api.abuseipdb.com/api/v2/check?ipAddress=8.8.8.8", []string{"Key", "{secret}", "Accept", "application/json"}},
	{"accuweather-key", "accuweather", "https://dataservice.accuweather.com/locations/v1/cities/autocomplete?apikey={secret}&q=----&language=en-us", []string{}},
	{"brandfetch-key", "brandfetch", "https://api.brandfetch.io/v2/brands/google.com", []string{"Authorization", "Bearer {secret}"}},
	{"geoipifi-key", "geoipifi", "https://geo.ipify.org/api/v2/country?apiKey={secret}&ipAddress=8.8.8.8", []string{}},
	{"webscraping-key", "webscraping", "https://api.webscrapingapi.com/v1?api_key={secret}&url=https://httpbin.org/status/200", []string{}},
	{"yelp-api-key", "yelp", "https://api.yelp.com/v3/businesses/search?term=delis&latitude=37.786882&longitude=-122.399972&limit=1", []string{"Authorization", "Bearer {secret}"}},
}

func init() {
	for _, c := range meteredChecks {
		if _, has := registry[c.detector]; has {
			continue
		}
		if v := c.verifier(); v != nil {
			v.Control = true
			v.OptIn, v.OptInClass = true, "metered"
			v.OptInReason = "each check spends one request of the key's quota; jsift --verify runs it"
			Register(v)
		}
	}
}
