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
	"web.whatweb.fingerprint":    1,
	"web.sslyze.tls":             1,
	"web.katana.endpoint":        1,
	"web.ffuf.match":             1,
	"api.schemathesis.case":      1,
	"web.nuclei.match":           1,
	"web.zap.alert":              1,
	"web.wapiti.result":          1,
	"net.nmap.port":              1,
	"binary.capa.capability":     1,
	"binary.yara.match":          1,
	"binary.floss.strings":       1,
	"source.gitleaks.finding":    1,
	"dep.syft.package":           1,
	"dep.grype.vulnerability":    1,
	"dep.osv.vulnerability":      1,
	"dynamic.strace.syscalls":    1,
	"dynamic.frida.events":       1,
	"binary.identify":            0,
}

func Interest(rule string) int {
	if v, ok := interests[rule]; ok {
		return v
	}
	return 0
}
