export type CheckId = "website" | "webapp" | "server" | "domain";

export interface CheckOption {
  id: CheckId;
  title: string;
  blurb: string;
  placeholder: string;
  sample: string;
  goal: (target: string) => string;
}

export const CHECKS: CheckOption[] = [
  {
    id: "website",
    title: "My website",
    blurb:
      "Look for common mistakes on a public website: missing protection, exposed files, outdated software and weak encryption.",
    placeholder: "https://example.com",
    sample: "https://my-shop.com",
    goal: (target) =>
      `Review ${target} for common website security problems: missing security headers, exposed admin or backup pages, outdated components, weak TLS, and obvious injection or access-control flaws. Confirm the important issues with evidence.`,
  },
  {
    id: "webapp",
    title: "A web app or login",
    blurb:
      "Test a web application for login, session and permission problems, and for unsafe handling of what users type.",
    placeholder: "https://app.example.com",
    sample: "https://app.mycompany.com",
    goal: (target) =>
      `Assess the web application at ${target} for authentication, session, access-control and input-handling weaknesses. Try safe, non-destructive checks and confirm the most important findings with evidence.`,
  },
  {
    id: "server",
    title: "A server or network address",
    blurb:
      "Check which services are reachable, spot outdated software banners and weak encryption, and look for missing authentication.",
    placeholder: "192.168.1.10",
    sample: "203.0.113.10",
    goal: (target) =>
      `Check ${target} for unnecessarily exposed network services, outdated software banners, weak TLS configuration, and default or missing authentication. Use non-destructive checks only.`,
  },
  {
    id: "domain",
    title: "A domain name",
    blurb:
      "Map what is publicly visible for a domain: subdomains, exposed services, certificate issues and other easy entry points.",
    placeholder: "example.com",
    sample: "mycompany.com",
    goal: (target) =>
      `Map the public footprint of ${target}: subdomains, exposed services, certificate and DNS issues, and the most important exposures. Stay within this domain and its subdomains.`,
  },
];

export function checkById(id: CheckId): CheckOption {
  return CHECKS.find((check) => check.id === id) ?? CHECKS[0];
}

export function normalizeTarget(id: CheckId, raw: string): string {
  const value = raw.trim();
  if (!value) throw new Error("Enter the address you want to check.");
  if (/\s/.test(value)) throw new Error("Remove the spaces from the address.");
  if (id === "website" || id === "webapp") {
    const withScheme = /^[a-z][a-z0-9+.-]*:\/\//i.test(value) ? value : `https://${value}`;
    let url: URL;
    try {
      url = new URL(withScheme);
    } catch {
      throw new Error("That does not look like a web address. Try something like https://example.com.");
    }
    if (url.protocol !== "http:" && url.protocol !== "https:") {
      throw new Error("Use a normal web address that starts with http:// or https://.");
    }
    if (!url.hostname) throw new Error("The address is missing a website name.");
    return url.href;
  }
  if (id === "domain") {
    const host = value
      .replace(/^[a-z][a-z0-9+.-]*:\/\//i, "")
      .split("/")[0]
      .split(":")[0]
      .toLowerCase();
    if (!/^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+$/.test(host)) {
      throw new Error("Enter a domain name like example.com (no https:// or page path).");
    }
    return host;
  }
  const host = value.replace(/^[a-z][a-z0-9+.-]*:\/\//i, "").replace(/\/.*$/, "");
  if (!host || !/^[A-Za-z0-9._:[\]/-]+$/.test(host)) {
    throw new Error("Enter a server address, IP or network range (for example 192.168.1.10 or 10.0.0.0/24).");
  }
  return host;
}

export function buildDescription(check: CheckOption, target: string, notes: string): string {
  const lines = [
    "Simple check requested from the beginner screen.",
    `Target: ${target}`,
    `Requested check: ${check.title}.`,
    "The owner confirmed they own this target or have written permission to test it.",
    `Scope: only ${target}. Do not test unrelated hosts.`,
  ];
  if (notes.trim()) lines.push(`Extra context from the owner: ${notes.trim()}`);
  return lines.join("\n");
}

export function buildGoal(check: CheckOption, target: string): string {
  return `${check.goal(target)} Only test ${target}; do not scan unrelated hosts. Do not run denial-of-service, destructive or persistence actions. Finish with a clear list of confirmed issues and the evidence behind each one.`;
}

export type Severity = "critical" | "high" | "medium" | "low";

const SEVERITY_ORDER: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3 };

export function sortFindings<T extends { severity: string; ts?: string }>(items: T[]): T[] {
  return [...items].sort((a, b) => {
    const bySeverity = (SEVERITY_ORDER[a.severity] ?? 9) - (SEVERITY_ORDER[b.severity] ?? 9);
    if (bySeverity !== 0) return bySeverity;
    return (b.ts ?? "").localeCompare(a.ts ?? "");
  });
}

export function severityLabel(severity: string): string {
  if (severity === "critical") return "Fix immediately";
  if (severity === "high") return "Fix soon";
  if (severity === "medium") return "Plan a fix";
  if (severity === "low") return "Low priority";
  return "Review";
}

export interface PlainAdvice {
  title: string;
  what: string;
  todo: string;
}

const ADVICE: { match: RegExp; advice: PlainAdvice }[] = [
  {
    match: /sql.?inject|sqli/,
    advice: {
      title: "The database can be tricked into revealing data",
      what: "A text box on the site can be used to run database commands. Someone could read, change or delete information they should not see.",
      todo: "Ask your developer to use parameterized queries (prepared statements) and to test every search, login and filter form.",
    },
  },
  {
    match: /cross.?site.?script|xss/,
    advice: {
      title: "A page can be made to run harmful code",
      what: "The site displays user input without cleaning it first, so an attacker could make the browser run code or steal a visitor's session.",
      todo: "Ask your developer to validate input and encode everything the page displays. Add a Content-Security-Policy as an extra layer.",
    },
  },
  {
    match: /ssrf|server.?side request/,
    advice: {
      title: "The server can be made to fetch internal addresses",
      what: "A feature that loads a link or image may be abused to reach internal systems that are not meant to be public.",
      todo: "Restrict which destinations the server may fetch, block private IP ranges, and require an allow-list for external services.",
    },
  },
  {
    match: /csrf|cross.?site request/,
    advice: {
      title: "Actions can be triggered from another website",
      what: "A logged-in user could be tricked into submitting a change (password, email, payment) from a malicious page.",
      todo: "Ask your developer to add anti-CSRF tokens and to use SameSite cookies for session handling.",
    },
  },
  {
    match: /remote code|code execution|command execution|command injection|deserializ|\brce\b/,
    advice: {
      title: "Someone may be able to run commands on the server",
      what: "A weakness lets an attacker execute their own commands or code on the machine that runs your site. This is one of the most serious kinds of issue.",
      todo: "Treat this as urgent. Ask your developer to patch the affected component, validate and encode input, and temporarily block the affected feature until it is fixed.",
    },
  },
  {
    match: /upload|file inclusion|path traversal|directory traversal/,
    advice: {
      title: "File handling is unsafe",
      what: "Uploads or file paths are not checked strictly enough, so someone may be able to store or read the wrong files.",
      todo: "Accept only the file types you need, rename uploads, store them outside the web root, and never build file paths from user input.",
    },
  },
  {
    match: /secret|api.?key|token|\.env|\.git|private key|hardcoded|embedded credential|credential leak/,
    advice: {
      title: "Private keys or passwords may be exposed",
      what: "A file or page appears to reveal a secret that should stay private. Anyone who finds it could act as your service.",
      todo: "Remove the secret from the public location, rotate it immediately, and check logs for misuse. Keep secrets in a secret manager.",
    },
  },
  {
    match: /kerberos|kerberoast|as.?rep|golden ticket|silver ticket/,
    advice: {
      title: "Domain sign-in tickets can be abused",
      what: "The way the domain hands out sign-in tickets can be tricked, which may let an attacker impersonate users or services.",
      todo: "Ask your administrator to use strong encryption for Kerberos, rotate service account passwords, and monitor for unusual ticket requests.",
    },
  },
  {
    match: /default credential|default password|weak password|anonymous|open .*service|exposed .*service/,
    advice: {
      title: "A service is open or uses default access",
      what: "A management page or service can be reached without proper protection, or still uses a well-known default setting.",
      todo: "Put the service behind authentication or a private network, change default credentials, and restrict who can reach it.",
    },
  },
  {
    match: /domain controller|domain admin|active directory|ntlm relay/,
    advice: {
      title: "The domain's central control can be reached",
      what: "An attacker reached or could reach the server that manages sign-in for the whole network. From there, more systems can be taken over.",
      todo: "Treat this as urgent. Isolate the affected system, reset privileged credentials, review domain admin accounts, and involve your IT provider.",
    },
  },
  {
    match: /redirect/,
    advice: {
      title: "Links can send visitors to another site",
      what: "An address on your site can be crafted to bounce visitors to an attacker-controlled page, which is often used in phishing.",
      todo: "Only allow redirect destinations from a fixed list, and warn visitors when they leave your site.",
    },
  },
  {
    match: /access control|authoriz|idor|privilege|permission|broken access/,
    advice: {
      title: "One user may be able to reach another user's data",
      what: "The site does not always check whether the person asking is allowed to see that record or perform that action.",
      todo: "Ask your developer to check permissions on the server for every request, not only in the browser, and to test with two different accounts.",
    },
  },
  {
    match: /auth|login|session|credential|password|mfa|2fa/,
    advice: {
      title: "Login or session handling needs attention",
      what: "There is a weakness around signing in, staying signed in, or protecting accounts from guessing and reuse.",
      todo: "Enable multi-factor authentication, enforce strong passwords, limit repeated login attempts, and rotate sessions after sign-in.",
    },
  },
  {
    match: /header|hsts|csp|content.security|cookie flag/,
    advice: {
      title: "Browser protections are missing",
      what: "The site does not ask the browser to apply some standard protections, which makes other attacks easier.",
      todo: "Ask your hosting provider or developer to add the recommended security headers (HSTS, CSP, X-Content-Type-Options, frame protection).",
    },
  },
  {
    match: /tls|ssl|certificate|cipher|encryption/,
    advice: {
      title: "Encryption is weak or misconfigured",
      what: "Traffic between visitors and the site may be protected with outdated settings or an expiring certificate.",
      todo: "Renew the certificate and disable old TLS versions and weak ciphers at your hosting provider or load balancer.",
    },
  },
  {
    match: /outdated|version|vulnerable component|cve|dependency/,
    advice: {
      title: "Software is out of date",
      what: "A component has known security fixes that are not installed yet.",
      todo: "Update the component to a supported version, then test the site. Ask your developer to enable automatic dependency updates.",
    },
  },
  {
    match: /disclos|directory listing|source code|debug|stack trace|information leak/,
    advice: {
      title: "The site reveals more information than it should",
      what: "Error pages, listings or debug output expose details that help an attacker understand and attack your system.",
      todo: "Turn off debug mode in production, disable directory listings, and show visitors a simple error page.",
    },
  },
];

export function plainAdvice(finding: { name?: string; vulnclass: string; summary?: string }): PlainAdvice {
  const text = `${finding.name ?? ""} ${finding.vulnclass} ${finding.summary ?? ""}`.toLowerCase();
  for (const rule of ADVICE) {
    if (rule.match.test(text)) return rule.advice;
  }
  return {
    title: "A security issue was found",
    what: "The technical report describes a weakness that should be reviewed by whoever maintains this system.",
    todo: "Open the full report and share it with your developer or hosting provider. Ask them to confirm the fix and retest.",
  };
}

export function friendlyTaskStatus(status: string): { label: string; hint: string } {
  switch (status) {
    case "created":
      return { label: "Getting ready", hint: "The assistant is preparing your check." };
    case "queued":
      return {
        label: "Waiting to start",
        hint: "Another check is using the assistant. This one starts automatically.",
      };
    case "running":
      return {
        label: "Checking now",
        hint: "The assistant is testing the target. You can leave this page open or come back later.",
      };
    case "paused":
      return { label: "Paused", hint: "The check is paused. Open the advanced console to resume it." };
    case "done":
      return { label: "Finished", hint: "The check is complete. The results are below." };
    case "failed":
      return {
        label: "Stopped with an error",
        hint: "The check could not finish. Any partial results are shown below.",
      };
    case "timeout":
      return { label: "Ran out of time", hint: "The check reached its time limit. Partial results are shown below." };
    default:
      return { label: status || "Unknown", hint: "Open the advanced console for more details." };
  }
}

export function isActiveStatus(status: string): boolean {
  return status === "created" || status === "queued" || status === "running" || status === "paused";
}

export function elapsedLabel(createdUnix?: number): string {
  if (!createdUnix) return "";
  const seconds = Math.max(0, Math.floor(Date.now() / 1000) - createdUnix);
  if (seconds < 60) return "less than a minute";
  const minutes = Math.floor(seconds / 60);
  if (minutes < 60) return `${minutes} minute${minutes === 1 ? "" : "s"}`;
  const hours = Math.floor(minutes / 60);
  return `${hours} hour${hours === 1 ? "" : "s"}`;
}
