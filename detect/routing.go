package detect

import (
	"regexp"
	"strings"
)

// Asset is the part of a snapshot asset that routing reads.
type Asset struct {
	ID           int64    `json:"id"`
	URL          string   `json:"url"`
	Technologies []string `json:"technologies"`
	ServiceName  string   `json:"service_name"`
	ServiceType  string   `json:"service_type"`
	Extra        string   `json:"extra"`
}

// Route is one offered pair of technology and data source. Formats lists what the specification allows for the
// pair; the engine writes Sigma, and the native formats (see NativeFormats) are written as variants under a Sigma rule.
type Route struct {
	Technology string   `json:"technology"`
	DataSource string   `json:"data_source"`
	Formats    []string `json:"formats"`
}

// MaxRoutingAssets is the number of assets routing reads; the rest is cut with a note.
const MaxRoutingAssets = 10

type routeRow struct {
	labels  []routeLabel
	sources []string
	formats []string
}

type routeLabel struct {
	name string
	re   *regexp.Regexp
}

func lab(name, pattern string) routeLabel {
	return routeLabel{name, regexp.MustCompile(`(?i)` + pattern)}
}

// routingTable is the table of the specification, row by row, in its order.
var routingTable = []routeRow{
	{[]routeLabel{lab("imperva", `\b(imperva|securesphere|incapsula)\b`)}, []string{"waf"}, []string{"sigma", "kql", "waf_imperva"}},
	{[]routeLabel{lab("f5", `\b(f5|big-?ip|asm|advanced waf)\b`)}, []string{"waf"}, []string{"sigma", "kql", "waf_f5"}},
	{[]routeLabel{lab("azure front door", `azure front ?door|\bfrontdoor\b`)}, []string{"waf"}, []string{"sigma", "kql"}},
	{[]routeLabel{
		lab("tomcat", `\btomcat\b`), lab("iis", `\biis\b`), lab("nginx", `\bnginx\b`), lab("apache", `\bapache\b`),
		lab("jetty", `\bjetty\b`), lab("node/express", `\bnode(\.js)?\b|\bexpress\b`), lab("php", `\bphp\b`),
		lab("asp.net", `asp\.net`), lab("java", `\b(java|jboss|wildfly|weblogic|websphere|glassfish)\b`),
	}, []string{"http_access"}, []string{"sigma", "kql"}},
	{[]routeLabel{
		lab("ssh", `\b(ssh|openssh)\b`), lab("smb", `\b(smb|cifs|samba)\b`), lab("rdp", `\b(rdp|ms-wbt-server)\b`),
		lab("ftp", `\b(ftp|ftps|sftp|vsftpd|proftpd)\b`), lab("ldap", `\b(ldap|ldaps)\b`),
	}, []string{"auth", "network"}, []string{"sigma", "kql", "suricata"}},
	{[]routeLabel{
		lab("postgresql", `\b(postgres|postgresql)\b`), lab("mysql", `\b(mysql|mariadb)\b`), lab("mssql", `\b(mssql|sql server|ms-sql)\b`),
		lab("oracle", `\boracle\b`), lab("redis", `\bredis\b`), lab("mongodb", `\bmongo(db)?\b`),
	}, []string{"network", "db_audit"}, []string{"sigma", "kql", "suricata"}},
	{[]routeLabel{lab("windows", `\b(windows|active directory)\b`)}, []string{"windows_security"}, []string{"sigma", "kql"}},
	{[]routeLabel{lab("linux", `\blinux\b`)}, []string{"linux_audit"}, []string{"sigma", "kql"}},
}

// Routing is the result of Route.
type Routing struct {
	Routes []Route  `json:"routes"`
	Notes  []string `json:"notes,omitempty"`
}

// RouteAssets is the deterministic technology routing: no model, case-insensitive matching on the technologies,
// the service name and the extra text of each asset. A web asset behind a detected WAF gets both the WAF route and
// http_access. The fallbacks are service_type 'http' (http_access) and anything else (network with sigma and
// suricata). Pairs are deduplicated in first-seen order.
func RouteAssets(assets []Asset) Routing {
	var out Routing
	if len(assets) > MaxRoutingAssets {
		out.Notes = append(out.Notes, "routing read the first 10 assets of "+itoa(len(assets)))
		assets = assets[:MaxRoutingAssets]
	}
	seen := map[string]bool{}
	add := func(tech, source string, formats []string) {
		k := tech + "\x00" + source
		if seen[k] {
			return
		}
		seen[k] = true
		out.Routes = append(out.Routes, Route{Technology: tech, DataSource: source, Formats: append([]string(nil), formats...)})
	}
	for _, a := range assets {
		hay := strings.Join(append(append([]string{}, a.Technologies...), a.ServiceName, a.Extra), "\n")
		matched := false
		for _, row := range routingTable {
			for _, l := range row.labels {
				if !l.re.MatchString(hay) {
					continue
				}
				matched = true
				for _, src := range row.sources {
					add(l.name, src, row.formats)
				}
				break
			}
		}
		if matched {
			continue
		}
		tech := strings.ToLower(strings.TrimSpace(a.ServiceName))
		if len(tech) > 128 {
			tech = tech[:128]
		}
		if strings.EqualFold(strings.TrimSpace(a.ServiceType), "http") {
			add(tech, "http_access", []string{"sigma", "kql"})
		} else {
			add(tech, "network", []string{"sigma", "suricata"})
		}
	}
	if len(out.Routes) == 0 {
		// A finding without an asset still gets the generic network route.
		add("", "network", []string{"sigma", "suricata"})
	}
	return out
}

// Offered reports whether the pair is one of the routes.
func (r Routing) Offered(technology, dataSource string) bool {
	for _, x := range r.Routes {
		if x.DataSource == dataSource && strings.EqualFold(x.Technology, technology) {
			return true
		}
	}
	return false
}

// DataSources returns the distinct data sources of the routes, in order.
func (r Routing) DataSources() []string {
	var out []string
	seen := map[string]bool{}
	for _, x := range r.Routes {
		if !seen[x.DataSource] {
			seen[x.DataSource] = true
			out = append(out, x.DataSource)
		}
	}
	return out
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}

// LogSource is the Sigma logsource code offers for a data source. The Sigma check requires the rule's logsource to
// equal it exactly.
func LogSource(dataSource string) map[string]string {
	switch dataSource {
	case "http_access":
		return map[string]string{"category": "webserver"}
	case "waf":
		return map[string]string{"category": "waf"}
	case "auth":
		return map[string]string{"category": "authentication"}
	case "network":
		return map[string]string{"category": "firewall"}
	case "db_audit":
		return map[string]string{"category": "database"}
	case "windows_security":
		return map[string]string{"product": "windows", "service": "security"}
	case "linux_audit":
		return map[string]string{"product": "linux", "service": "auditd"}
	}
	return nil
}
