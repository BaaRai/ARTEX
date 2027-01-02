import os
import glob
import shlex
import shutil
import sys
from dataclasses import dataclass, field
from urllib.parse import urlparse

ROOT = os.environ.get("ARTEX_ROOT", r"D:\artex")
BIN = os.path.join(ROOT, "_toolchain", "bin")
GOBIN = os.path.join(ROOT, "_toolchain", "gobin")
NPM = os.path.join(ROOT, "_toolchain", "npm")
JDK = os.path.join(ROOT, "_toolchain", "jdk21")
JARS = os.path.join(ROOT, "_toolchain", "jars")
VENVS = os.path.join(ROOT, "_toolchain", "venvs")
WORDLIST = os.path.join(ROOT, "wordlists", "seclists", "Discovery", "Web-Content", "common.txt")
WORDLIST_BIG = os.path.join(ROOT, "wordlists", "seclists", "Discovery", "Web-Content", "directory-list-2.3-medium.txt")
OPENGREP = os.path.join(ROOT, "_toolchain", "opt", "opengrep", "opengrep.exe")
SPOTBUGS = os.path.join(ROOT, "_toolchain", "opt", "spotbugs", "spotbugs-4.8.6", "bin", "spotbugs.bat")
FINDSECBUGS = os.path.join(ROOT, "_toolchain", "dl", "newtools", "findsecbugs.jar")
RETIRE = os.path.join(ROOT, "_toolchain", "npm", "node_modules", ".bin", "retire.cmd")
APKID = os.path.join(ROOT, "_toolchain", "venvs", "apk", "Scripts", "apkid.exe")
APKLEAKS = os.path.join(ROOT, "_toolchain", "venvs", "apk", "Scripts", "apkleaks.exe")
ZAPSCAN = os.path.join(ROOT, "_toolchain", "bin", "zapscan.cmd")
NUCLEI_HEADERS = os.path.join(os.environ.get("USERPROFILE", r"C:\Users\ACER"), "nuclei-templates", "http", "misconfiguration", "http-missing-security-headers.yaml")
NUCLEI_SPRING = os.path.join(os.environ.get("USERPROFILE", r"C:\Users\ACER"), "nuclei-templates", "http", "misconfiguration", "springboot")

PATH_EXTRA = [BIN, GOBIN, NPM, os.path.join(JDK, "bin"), os.path.join(ROOT, "_toolchain", "go", "bin")]


def tool_env():
    env = dict(os.environ)
    env["PATH"] = ";".join(PATH_EXTRA + [env.get("PATH", "")])
    env["JAVA_HOME"] = JDK
    env["PYTHONIOENCODING"] = "utf-8"
    env["PYTHONUNBUFFERED"] = "1"
    env["NO_COLOR"] = "1"
    env.pop("DISPLAY", None)
    return env


@dataclass
class Target:
    raw: str
    kind: str = ""

    @property
    def url(self):
        raw = self.raw.strip()
        if raw.startswith(("http://", "https://")):
            return raw
        hostpart = raw.split("/")[0]
        http = ":" in hostpart and not hostpart.endswith((":443", ":8443", ":9443"))
        return ("http://" if http else "https://") + hostpart

    @property
    def parsed(self):
        return urlparse(self.url)

    @property
    def scheme(self):
        return self.parsed.scheme or "https"

    @property
    def host(self):
        p = self.parsed
        if p.hostname:
            return p.hostname
        return self.raw.split("/")[0].split(":")[0]

    @property
    def port(self):
        p = self.parsed
        if p.port:
            return p.port
        return 443 if p.scheme == "https" else 80

    @property
    def hostport(self):
        return f"{self.host}:{self.port}"

    @property
    def origin(self):
        return f"{self.scheme}://{self.hostport}"

    def is_path(self):
        return os.path.isabs(self.raw) or self.raw.startswith(".") or os.path.exists(self.raw)


@dataclass
class Tool:
    id: str
    name: str
    category: str
    desc: str
    exe: str = ""
    version_args: list = field(default_factory=list)
    risk: str = "safe"
    target_kind: str = "url"
    build: object = None
    available: object = None
    version: str = ""
    blocked: bool = False
    cwd_target: bool = False

    def resolve(self):
        if os.path.isabs(self.exe):
            return self.exe if os.path.exists(self.exe) else None
        for d in (BIN, GOBIN, NPM, os.path.join(JDK, "bin")):
            for ext in (".exe", ".cmd", ".bat"):
                p = os.path.join(d, self.exe + ext)
                if os.path.exists(p):
                    return p
        return shutil.which(self.exe)

    def args(self, target: Target, options=None):
        options = options or {}
        return self.build(target, options) if self.build else [target.raw]


def _u(t, extra=None):
    a = [t.url]
    return a + (extra or [])


def _host(t, extra=None):
    return [t.host] + (extra or [])


def _hp(t, extra=None):
    return [t.hostport] + (extra or [])


def _dnsx_args(t, o):
    p = os.path.join(o.get("outdir", "."), "dnsx-in.txt")
    with open(p, "w", encoding="utf-8") as f:
        f.write(t.host + "\n")
    return ["-l", p, "-silent", "-a", "-resp"]


def _classes_out(t, o):
    p = os.path.join(o.get("outdir", "."), "classes")
    os.makedirs(p, exist_ok=True)
    return p


def _javac_args(t, o):
    srcs = glob.glob(os.path.join(t.raw, "**", "*.java"), recursive=True)
    argfile = os.path.join(o.get("outdir", "."), "javac-sources.txt")
    with open(argfile, "w", encoding="utf-8") as f:
        for s in srcs:
            f.write('"%s"\n' % s.replace("\\", "\\\\"))
    return ["-nowarn", "-encoding", "UTF-8", "-d", _classes_out(t, o), "@" + argfile]


def _spotbugs_target(t, o):
    classes = os.path.join(o.get("outdir", "."), "classes")
    if os.path.isdir(classes) and glob.glob(os.path.join(classes, "**", "*.class"), recursive=True):
        return classes
    return t.raw


def _spotbugs_args(t, o):
    return ["-textui", "-effort:max", "-low", "-progress", "-pluginList", FINDSECBUGS, _spotbugs_target(t, o)]


TOOLS = {}


def reg(tool):
    TOOLS[tool.id] = tool
    return tool


reg(Tool("wafw00f", "wafw00f", "web", "Detects web application firewalls.", "wafw00f",
         ["--version"], "safe", "url", lambda t, o: _u(t, ["-a"])))
reg(Tool("nikto", "Nikto", "web", "Web server misconfiguration and outdated software checks.", "nikto",
         ["-Version"], "safe", "url",
         lambda t, o: ["-h", t.host, "-p", str(t.port), "-maxtime", "8m", "-nointeractive"]))
reg(Tool("nuclei", "Nuclei", "web", "Template-based vulnerability checks (non-intrusive templates only).", "nuclei",
         ["-version"], "safe", "url",
         lambda t, o: ["-u", t.url, "-severity", "low,medium,high,critical", "-exclude-tags",
                       "intrusive,dos,fuzz,mc", "-timeout", "5", "-retries", "1", "-c", "50", "-rl", "300", "-silent", "-stats", "-no-color"]))
reg(Tool("dirsearch", "dirsearch", "web", "Brute-forces web paths and files.", "dirsearch",
         ["--version"], "moderate", "url",
         lambda t, o: ["-u", t.url, "-w", o.get("wordlist") or WORDLIST, "-t", "20", "--format", "plain",
                       "--exclude-status", "404", "-q"]))
reg(Tool("feroxbuster", "feroxbuster", "web", "Fast recursive content discovery.", "feroxbuster",
         ["--version"], "moderate", "url",
         lambda t, o: ["-u", t.url, "-w", o.get("wordlist") or WORDLIST, "-t", "20", "--status-codes",
                       "200,204,301,302,401,403", "-q", "--no-state"]))
reg(Tool("ffuf", "ffuf", "web", "Fuzzing for paths and parameters (uses FUZZ keyword).", "ffuf",
         ["-V"], "moderate", "url",
         lambda t, o: ["-u", t.origin + "/FUZZ", "-w", o.get("wordlist") or WORDLIST, "-mc",
                       "200,204,301,302,401,403", "-t", "20", "-s"]))
reg(Tool("wapiti", "Wapiti", "web", "Black-box web vulnerability scanner (moderate modules).", "wapiti",
         ["--version"], "moderate", "url",
         lambda t, o: ["-u", t.url, "-f", "json", "-o", o.get("outfile", "wapiti.json"), "--flush-session",
                       "-m", "sql,xss,exec,file,redirect,upload,backup,methods,csrf,cms,http_headers,cookieflags,crlf"]))
reg(Tool("arjun", "Arjun", "api", "HTTP parameter discovery.", "arjun",
         ["--help"], "moderate", "url", lambda t, o: ["-u", t.url, "-oT", "arjun.txt"]))
reg(Tool("graphqlmap", "GraphQLmap", "api", "GraphQL endpoint enumeration.", "graphqlmap",
         ["--help"], "moderate", "url", lambda t, o: ["-u", t.url]))
reg(Tool("jwt_tool", "JWT Tool", "api", "JWT analysis (expert: needs a token).", "jwt_tool",
         ["-h"], "active", "url", lambda t, o: ["-t", t.url] + shlex.split(o.get("extra", ""))))

reg(Tool("testssl", "testssl.sh", "tls", "TLS/SSL cipher and protocol audit.", "testssl",
         ["--version"], "safe", "host",
         lambda t, o: ["--color", "0", "--quiet", "--connect-timeout", "10", "--openssl-timeout", "10", t.hostport]))
reg(Tool("sslyze", "SSLyze", "tls", "TLS configuration scanner.", "sslyze",
         ["--help"], "safe", "host", lambda t, o: [t.hostport]))

reg(Tool("nmap", "Nmap", "network", "Port and service discovery (TCP connect scan, no admin needed).", "nmap",
         ["--version"], "safe", "host",
         lambda t, o: ["-sT", "-sV", "--top-ports", "200", "-T4", "--open", t.host]))
reg(Tool("rustscan", "RustScan", "network", "Fast port scanner.", "rustscan",
         ["--version"], "safe", "host",
         lambda t, o: ["-a", t.host, "--range", "1-1000", "--greppable", "-b", "500"]))
reg(Tool("naabu", "Naabu", "network", "Port scanner (may need elevated privileges).", "naabu",
         ["-version"], "moderate", "host", lambda t, o: ["-host", t.host, "-top-ports", "200", "-silent"]))
reg(Tool("kiterunner", "Kiterunner", "api", "API endpoint discovery (blocked by Windows app control here).", "kr",
         ["--help"], "moderate", "url",
         lambda t, o: ["scan", t.url, "-w", os.path.join(ROOT, "wordlists", "seclists", "Discovery", "Web-Content", "api-endpoints.txt")]))

reg(Tool("subfinder", "Subfinder", "recon", "Passive subdomain enumeration.", "subfinder",
         ["-version"], "safe", "domain", lambda t, o: ["-d", t.host, "-silent"]))
reg(Tool("amass", "Amass", "recon", "Passive attack-surface enumeration.", "amass",
         ["-version"], "safe", "domain", lambda t, o: ["enum", "-passive", "-d", t.host]))
reg(Tool("dnsx", "dnsx", "recon", "DNS resolution and record checks.", "dnsx",
         ["-version"], "safe", "domain",
         lambda t, o: _dnsx_args(t, o)))
reg(Tool("httpx", "httpx", "recon", "HTTP probing, titles and technologies.", "httpx",
         ["-version"], "safe", "url",
         lambda t, o: ["-u", t.url, "-silent", "-title", "-tech-detect", "-status-code", "-no-color"]))
reg(Tool("theHarvester", "theHarvester", "recon", "Emails, hosts and names from public sources.", "theharvester",
         ["--help"], "safe", "domain", lambda t, o: ["-d", t.host, "-b", "bing,duckduckgo", "-l", "100"]))
reg(Tool("sherlock", "Sherlock", "osint", "Username search across social networks.", "sherlock",
         ["--version"], "safe", "username", lambda t, o: [t.raw, "--timeout", "10"]))
reg(Tool("holehe", "Holehe", "osint", "Email registration check on public services.", "holehe",
         ["--help"], "safe", "email", lambda t, o: [t.raw, "--only-used", "--no-color"]))
reg(Tool("cloud_enum", "cloud_enum", "cloud", "Public cloud storage enumeration.", "cloud_enum",
         ["-h"], "safe", "domain", lambda t, o: ["-k", t.host.split(".")[0]]))
reg(Tool("prowler", "Prowler", "cloud", "Cloud posture checks (needs cloud credentials).", "prowler",
         ["--version"], "safe", "cloud", lambda t, o: ["aws", "--severity", "high", "critical"]))
reg(Tool("scoutsuite", "ScoutSuite", "cloud", "Multi-cloud configuration audit.", "scoutsuite",
         ["--help"], "safe", "cloud", lambda t, o: ["aws"]))
reg(Tool("enumerate-iam", "enumerate-iam", "cloud", "Enumerates permissions of AWS keys.", "enumerate-iam",
         ["--help"], "active", "cloud", lambda t, o: ["--access-key", o.get("access_key", ""),
                                                      "--secret-key", o.get("secret_key", "")]))

reg(Tool("semgrep", "Semgrep", "sast", "Static analysis with community rules.", "semgrep",
         ["--version"], "safe", "path", lambda t, o: ["--config", "auto", "--quiet", "--no-git-ignore", t.raw]))
reg(Tool("bandit", "Bandit", "sast", "Python security linter.", "bandit",
         ["--version"], "safe", "path", lambda t, o: ["-r", t.raw, "-q", "-f", "txt"]))
reg(Tool("gitleaks", "Gitleaks", "sast", "Secret scanning in source trees (blocked by Windows Application Control here).", "gitleaks",
         ["version"], "safe", "path", lambda t, o: ["dir", t.raw, "--no-banner", "-v"], blocked=True))
reg(Tool("trivy", "Trivy", "sast", "Vulnerability and misconfiguration scanning.", "trivy",
         ["--version"], "safe", "path",
         lambda t, o: (["image", "--quiet", "--scanners", "vuln,secret", t.raw] if t.kind == "image"
                       else ["fs", "--quiet", "--scanners", "vuln,misconfig,secret", t.raw])))
reg(Tool("checkov", "Checkov", "sast", "Infrastructure-as-code misconfiguration checks.", "checkov",
         ["--version"], "safe", "path", lambda t, o: ["-d", t.raw, "--compact", "--quiet"]))
reg(Tool("kics", "KICS", "sast", "IaC security scanner.", "kics",
         ["version"], "safe", "path", lambda t, o: ["scan", "-p", t.raw, "--no-progress"]))
reg(Tool("horusec", "Horusec", "sast", "Multi-language SAST orchestrator.", "horusec",
         ["version"], "safe", "path", lambda t, o: ["start", "-p", t.raw, "-D"]))
reg(Tool("kubescape", "Kubescape", "container", "Kubernetes manifest posture scan.", "kubescape",
         ["version"], "safe", "path", lambda t, o: ["scan", "framework", "nsa", t.raw]))
reg(Tool("grype", "Grype", "container", "Image vulnerability scanner (blocked by app control).", "grype",
         ["--version"], "safe", "image", lambda t, o: [t.raw, "-q"]))
reg(Tool("syft", "Syft", "container", "SBOM generator (blocked by app control).", "syft",
         ["--version"], "safe", "image", lambda t, o: [t.raw, "-q"]))

reg(Tool("jadx", "jadx", "mobile", "APK decompiler.", "jadx",
         ["--version"], "safe", "path",
         lambda t, o: ["-d", os.path.join(o.get("outdir", "."), "jadx-out"), t.raw]))
reg(Tool("apktool", "Apktool", "mobile", "APK unpacker.", "apktool",
         ["--version"], "safe", "path",
         lambda t, o: ["d", t.raw, "-o", os.path.join(o.get("outdir", "."), "apktool-out"), "-f"]))
reg(Tool("frida-ps", "Frida", "mobile", "Dynamic instrumentation (needs a device/emulator).", "frida-ps",
         ["--version"], "active", "none", lambda t, o: ["-U"]))
reg(Tool("objection", "Objection", "mobile", "Runtime mobile exploration (needs a device).", "objection",
         ["version"], "active", "none", lambda t, o: ["explore", "-n", "com.example.app"]))

reg(Tool("netexec", "NetExec", "ad", "AD/SMB enumeration and checks (needs credentials).", "nxc",
         ["--version"], "active", "host",
         lambda t, o: ["smb", t.host, "-u", o.get("username", ""), "-p", o.get("password", ""), "--shares"]))
reg(Tool("ldapdomaindump", "ldapdomaindump", "ad", "LDAP domain dump (needs credentials).", "ldapdomaindump",
         ["--help"], "active", "host",
         lambda t, o: ["-u", o.get("domain", "") + "\\" + o.get("username", ""), "-p", o.get("password", ""),
                       t.host]))
reg(Tool("kerbrute", "Kerbrute", "ad", "Kerberos user enumeration.", "kerbrute",
         ["--help"], "active", "domain",
         lambda t, o: ["userenum", "-d", t.host, "--dc", o.get("dc", t.host),
                       os.path.join(ROOT, "wordlists", "seclists", "Usernames", "top-usernames-shortlist.txt")]))
reg(Tool("certipy", "Certipy", "ad", "AD CS enumeration (needs credentials).", "certipy",
         ["--help"], "active", "host",
         lambda t, o: ["find", "-u", o.get("username", ""), "-p", o.get("password", ""), "-dc-ip", t.host]))

reg(Tool("joomscan", "JoomScan", "cms", "Joomla vulnerability scanner.", "joomscan",
         ["--help"], "safe", "url", lambda t, o: ["-u", t.url]))
reg(Tool("sqlmap", "sqlmap", "web", "SQL injection (expert, active testing).", "sqlmap",
         ["--version"], "active", "url",
         lambda t, o: ["-u", t.url, "--batch", "--level", "1", "--risk", "1", "--smart", "--output-dir",
                       os.path.join(o.get("outdir", "."), "sqlmap")]))
reg(Tool("commix", "Commix", "web", "OS command injection (expert, active testing).", "commix",
         ["--version"], "active", "url",
         lambda t, o: ["--url", t.url, "--batch"]))
reg(Tool("xsstrike", "XSStrike", "web", "XSS fuzzing (expert, active testing).", "xsstrike",
         ["--help"], "active", "url", lambda t, o: ["-u", t.url, "--skip"]))
reg(Tool("ssrfmap", "SSRFmap", "web", "SSRF testing (expert, needs a request file).", "ssrfmap",
         ["--help"], "active", "url", lambda t, o: ["-u", t.url]))
reg(Tool("nikto2", "Nikto (full tuning)", "web", "Nikto with extended tuning (expert).", "nikto",
         ["-Version"], "moderate", "url",
         lambda t, o: ["-h", t.host, "-p", str(t.port), "-Tuning", "123b", "-maxtime", "10m"]))

reg(Tool("javac", "javac", "sast", "Compiles Java sources so bytecode scanners can run.", "javac",
         ["-version"], "safe", "path", _javac_args))
reg(Tool("spotbugs", "SpotBugs + FindSecBugs", "sast", "Java bytecode security review (SQLi, deserialization, command injection, weak crypto).", SPOTBUGS,
         ["-version"], "safe", "path", _spotbugs_args))
reg(Tool("opengrep", "Opengrep", "sast", "Multi-language static analysis with community security rules.", OPENGREP,
         ["--version"], "safe", "path",
         lambda t, o: ["scan", "--config", "auto", "--json", "--quiet", t.raw]))
reg(Tool("detect-secrets", "detect-secrets", "sast", "Secret detection in source trees.", "detect-secrets",
         ["--version"], "safe", "path", lambda t, o: ["scan", "--all-files",
             "--exclude-files", r"node_modules|\.min\.js$|package-lock\.json|yarn\.lock|\.map$|dist[\\/]|build[\\/]"],
         cwd_target=True))

reg(Tool("retire", "Retire.js", "sast", "Finds vulnerable JavaScript libraries (npm and bundled files).", RETIRE,
         ["--version"], "safe", "path",
         lambda t, o: ["--path", t.raw, "--outputformat", "json", "--outputpath",
                       os.path.join(o.get("outdir", "."), "retire.json")]))
reg(Tool("npm-audit", "npm audit", "sast", "Audits npm dependencies from package-lock.json.", "npm",
         ["--version"], "safe", "path",
         lambda t, o: ["audit", "--json", "--prefix", t.raw]))

reg(Tool("nuclei-headers", "Nuclei: security headers", "web", "Checks for missing HTTP security headers.", "nuclei",
         ["-version"], "safe", "url",
         lambda t, o: ["-u", t.url, "-t", NUCLEI_HEADERS, "-silent", "-no-color"]))
reg(Tool("nuclei-spring", "Nuclei: Spring Boot", "api", "Detects exposed Spring Boot Actuator endpoints.", "nuclei",
         ["-version"], "safe", "url",
         lambda t, o: ["-u", t.url, "-t", NUCLEI_SPRING, "-silent", "-no-color", "-timeout", "5"]))
reg(Tool("zap", "ZAP Quick Scan", "web", "OWASP ZAP baseline passive+active crawl of a web URL.", ZAPSCAN,
         ["-version"], "moderate", "url",
         lambda t, o: ["-cmd", "-dir", os.path.join(o.get("outdir", "."), "zap-home"),
                       "-quickurl", t.url, "-quickout", os.path.join(o.get("outdir", "."), "zap.html"),
                       "-quickprogress"]))

reg(Tool("apkid", "APKiD", "mobile", "Identifies APK packers, protectors and compilers.", APKID,
         ["--version"], "safe", "path", lambda t, o: ["-j", t.raw]))
reg(Tool("apkleaks", "APKLeaks", "mobile", "Extracts URIs, endpoints and secrets from an APK.", APKLEAKS,
         ["-h"], "safe", "path",
         lambda t, o: ["-f", t.raw, "-o", os.path.join(o.get("outdir", "."), "apkleaks.txt")]))

PROFILES = [
    {
        "id": "java-app",
        "name": "Java App (source)",
        "desc": "Compiles Java code, then runs SpotBugs+FindSecBugs, Opengrep rules, dependency audit and secret scan.",
        "icon": "code",
        "target": "path",
        "steps": ["javac", "spotbugs", "opengrep", "trivy", "detect-secrets"],
        "est": "5-25 min",
    },
    {
        "id": "spring-api",
        "name": "Spring Boot API (live)",
        "desc": "Checks a running Spring Boot service for exposed Actuator endpoints, parameters and web issues.",
        "icon": "plug",
        "target": "url",
        "steps": ["nuclei-spring", "arjun", "wapiti", "nuclei"],
        "est": "15-40 min",
    },
    {
        "id": "react-app",
        "name": "React / Node App (source)",
        "desc": "Audits npm dependencies (npm audit + Retire.js), scans JS/TS rules and secrets, checks lockfiles.",
        "icon": "code",
        "target": "path",
        "steps": ["npm-audit", "retire", "opengrep", "detect-secrets", "trivy"],
        "est": "5-20 min",
    },
    {
        "id": "react-web",
        "name": "React Web App (live URL)",
        "desc": "Live checks for a deployed frontend: security headers, known CVEs, server config, TLS and ZAP baseline.",
        "icon": "globe",
        "target": "url",
        "steps": ["nuclei-headers", "nuclei", "nikto", "testssl", "zap"],
        "est": "15-45 min",
    },
    {
        "id": "flutter-app",
        "name": "Flutter Android APK",
        "desc": "Fingerprints the APK, extracts secrets/endpoints and decompiles Dart/Java resources for review.",
        "icon": "phone",
        "target": "path",
        "steps": ["apkid", "apkleaks", "jadx", "apktool"],
        "est": "5-20 min",
    },
    {
        "id": "web-quick",
        "name": "Website Quick Check",
        "desc": "Safe, read-only checks: firewall, server misconfig, known CVEs, TLS.",
        "icon": "globe",
        "target": "url",
        "steps": ["wafw00f", "nikto", "nuclei", "testssl"],
        "est": "5-15 min",
    },
    {
        "id": "web-deep",
        "name": "Website Thorough Check",
        "desc": "Adds content discovery and a broader web scanner. Louder but still non-destructive.",
        "icon": "search",
        "target": "url",
        "steps": ["wafw00f", "nikto", "nuclei", "testssl", "feroxbuster", "wapiti"],
        "est": "20-60 min",
    },
    {
        "id": "recon",
        "name": "Domain Recon",
        "desc": "DNS records, live hosts and technology fingerprinting from public sources.",
        "icon": "radar",
        "target": "domain",
        "steps": ["subfinder", "dnsx", "httpx"],
        "est": "5-20 min",
    },
    {
        "id": "network",
        "name": "Network Port Check",
        "desc": "TCP port and service discovery against one host (no admin rights needed).",
        "icon": "network",
        "target": "host",
        "steps": ["nmap", "rustscan"],
        "est": "2-10 min",
    },
    {
        "id": "tls",
        "name": "TLS / Certificate Check",
        "desc": "Protocols, ciphers, certificate chain and known TLS issues.",
        "icon": "lock",
        "target": "host",
        "steps": ["testssl", "sslyze"],
        "est": "5-15 min",
    },
    {
        "id": "cms",
        "name": "CMS Check (Joomla/Drupal)",
        "desc": "Detects CMS version and known vulnerable components.",
        "icon": "layers",
        "target": "url",
        "steps": ["joomscan"],
        "est": "5-15 min",
    },
    {
        "id": "api",
        "name": "API Check",
        "desc": "Parameter discovery and API-focused template checks.",
        "icon": "plug",
        "target": "url",
        "steps": ["arjun", "nuclei"],
        "est": "5-20 min",
    },
    {
        "id": "sast",
        "name": "Source Code Scan",
        "desc": "Secrets, vulnerable dependencies and insecure code patterns in a local folder.",
        "icon": "code",
        "target": "path",
        "steps": ["semgrep", "bandit", "gitleaks", "trivy", "checkov"],
        "est": "5-30 min",
    },
    {
        "id": "container",
        "name": "Container / K8s Check",
        "desc": "Image vulnerabilities and Kubernetes manifest posture.",
        "icon": "box",
        "target": "image",
        "steps": ["trivy"],
        "est": "5-15 min",
    },
    {
        "id": "mobile",
        "name": "Android APK Check",
        "desc": "Decompiles an APK and extracts manifest/resources for review.",
        "icon": "phone",
        "target": "path",
        "steps": ["jadx", "apktool"],
        "est": "2-10 min",
    },
]

CATEGORY_LABELS = {
    "web": "Web application",
    "api": "API",
    "tls": "TLS",
    "network": "Network",
    "recon": "Recon",
    "osint": "OSINT",
    "cloud": "Cloud",
    "sast": "Code / IaC",
    "container": "Container",
    "mobile": "Mobile",
    "ad": "Active Directory",
    "cms": "CMS",
}

