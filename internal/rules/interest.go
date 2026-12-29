package rules

// Interest ranks rules for the digest. Higher is more interesting. Unknown
// rules rank 0.
var interests = map[string]int{
	"web.cookie.flags":           3,
	"web.header.hsts":            2,
	"web.header.csp":             2,
	"web.header.xcto":            1,
	"web.header.xfo":             1,
	"web.header.referrer_policy": 1,
	"web.redirect.hop":           1,
	"web.httpx.endpoint":         1,
	"web.testssl.tls":            1,
	"binary.identify":            0,
}

func Interest(rule string) int {
	if v, ok := interests[rule]; ok {
		return v
	}
	return 0
}
