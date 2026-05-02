import { z } from 'zod';
import net from 'net';
import dns from 'node:dns/promises';

const RequestSchema = z.object({
  url: z.string().url(),
});

type HeaderMap = Record<string, string>;

function normalizeHeaders(headers: Headers): HeaderMap {
  const map: HeaderMap = {};
  headers.forEach((value, key) => {
    map[key.toLowerCase()] = value;
  });
  return map;
}

function basicChecks(urlString: string, headers: HeaderMap, html: string) {
  const url = new URL(urlString);
  const isHttps = url.protocol === 'https:';
  const findings: Array<{ id: string; title: string; severity: 'low' | 'medium' | 'high'; description: string; recommendation: string; evidence?: string }> = [];

  const add = (
    id: string,
    title: string,
    severity: 'low' | 'medium' | 'high',
    description: string,
    recommendation: string,
    evidence?: string,
  ) => findings.push({ id, title, severity, description, recommendation, evidence });

  if (!isHttps) {
    add(
      'no-https',
      'Site not using HTTPS',
      'high',
      'The provided URL does not enforce HTTPS.',
      'Serve the site over HTTPS and redirect all HTTP traffic to HTTPS.',
      urlString,
    );
  }

  const hsts = headers['strict-transport-security'];
  if (isHttps && !hsts) {
    add(
      'missing-hsts',
      'Missing HSTS header',
      'medium',
      'Strict-Transport-Security header is not present.',
      'Add Strict-Transport-Security with an appropriate max-age and includeSubDomains; preload where appropriate.',
    );
  }

  if (!headers['content-security-policy']) {
    add(
      'missing-csp',
      'Missing Content-Security-Policy',
      'high',
      'Content-Security-Policy header is not present, increasing XSS risk.',
      'Define a restrictive CSP (script-src, object-src, base-uri, frame-ancestors, etc.).',
    );
  }

  if (!headers['x-content-type-options']) {
    add(
      'missing-xcto',
      'Missing X-Content-Type-Options',
      'low',
      'X-Content-Type-Options header is not present.',
      'Add X-Content-Type-Options: nosniff.',
    );
  }

  if (!headers['x-frame-options'] && !headers['content-security-policy']?.includes('frame-ancestors')) {
    add(
      'missing-xfo',
      'Missing Clickjacking Protection',
      'medium',
      'Neither X-Frame-Options nor CSP frame-ancestors are set.',
      'Use X-Frame-Options: DENY or SAMEORIGIN, or CSP frame-ancestors to restrict framing.',
    );
  }

  if (!headers['referrer-policy']) {
    add(
      'missing-referrer-policy',
      'Missing Referrer-Policy',
      'low',
      'Referrer-Policy header is not present.',
      "Set Referrer-Policy to 'no-referrer' or 'strict-origin-when-cross-origin' as appropriate.",
    );
  }

  if (!headers['permissions-policy'] && !headers['feature-policy']) {
    add(
      'missing-permissions-policy',
      'Missing Permissions-Policy',
      'low',
      'Permissions-Policy header is not present.',
      'Add a Permissions-Policy to limit powerful browser features (e.g., camera, geolocation).',
    );
  }

  if (headers['server']) {
    add(
      'server-header-present',
      'Server header reveals technology',
      'low',
      `Server header is present: ${headers['server']}`,
      'Omit or genericize the Server header to reduce fingerprinting.',
      headers['server'],
    );
  }

  // Mixed content detection (simple heuristic)
  if (isHttps && /src\s*=\s*"http:\/\//i.test(html)) {
    add(
      'mixed-content',
      'Mixed content references detected',
      'medium',
      'HTTPS page loads resources over HTTP.',
      'Update links to use HTTPS or protocol-relative URLs.',
    );
  }

  // Outdated library heuristic (very naive)
  const scriptSrcs = Array.from(html.matchAll(/<script[^>]*src=["']([^"']+)["'][^>]*>/gi)).map((m) => m[1]);
  const jquery = scriptSrcs.find((s) => /jquery(-\d|\.\d)/i.test(s));
  if (jquery && /jquery-([0-2]\.|1\.)/i.test(jquery)) {
    add(
      'outdated-jquery',
      'Possible outdated jQuery detected',
      'medium',
      `Detected script: ${jquery}`,
      'Upgrade to the latest jQuery version or remove if unnecessary.',
      jquery,
    );
  }

  return findings;
}

export async function POST(request: Request) {
  try {
    const body = await request.json();
    const parsed = RequestSchema.safeParse(body);
    if (!parsed.success) {
      return Response.json({ error: 'Invalid request body' }, { status: 400 });
    }

    const targetUrl = parsed.data.url;

    // Resolve host for port scanning
    const target = new URL(targetUrl);
    let hostToScan = target.hostname;
    try {
      const lookups = await dns.lookup(hostToScan, { all: true });
      if (lookups && lookups.length > 0) {
        hostToScan = lookups[0].address;
      }
    } catch {
      // If DNS lookup fails, keep original hostname; net can still attempt connect
    }

    // Fetch with limited size/timeouts
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 15000);

    const res = await fetch(targetUrl, {
      // @ts-ignore: Next.js runtime supports fetch in route handlers
      redirect: 'follow',
      signal: controller.signal,
      headers: { 'User-Agent': 'Cyber-Scanner/1.0' },
    }).catch((err) => {
      return { ok: false, status: 0, statusText: String(err), headers: new Headers(), text: async () => '' } as Response;
    });

    clearTimeout(timeout);

    const headersMap = normalizeHeaders(res.headers);
    const html = await res.text().then((t) => t.slice(0, 300_000));

    const ruleFindings = basicChecks(targetUrl, headersMap, html);

    // --- Port Scanning (non-intrusive TCP connect) ---
    const defaultPorts = [
      20, 21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 389, 443, 445, 465, 5000, 5432,
      587, 5900, 593, 993, 995, 1433, 1521, 2049, 2375, 27017, 3306, 3389, 4000, 50000,
      6379, 7001, 7002, 8000, 8080, 8081, 8088, 8443, 8888, 9000, 9200,
    ];

    const scanPort = (host: string, port: number, timeout = 1200) =>
      new Promise<{ port: number; status: 'open' | 'closed'; responseTime?: string; reason?: string }>((resolve) => {
        const socket = new net.Socket();
        socket.setTimeout(timeout);
        const start = Date.now();

        const finalize = (status: 'open' | 'closed', reason?: string) => {
          const rt = `${Date.now() - start}ms`;
          try { socket.destroy(); } catch {}
          resolve({ port, status, responseTime: rt, reason });
        };

        socket.once('connect', () => finalize('open'));
        socket.once('timeout', () => finalize('closed', 'timeout'));
        socket.once('error', (err) => finalize('closed', err?.message || 'error'));

        try {
          socket.connect(port, host);
        } catch (e: any) {
          finalize('closed', e?.message || 'connect failed');
        }
      });

    const portScanResults = await Promise.all(
      defaultPorts.map((p) => scanPort(hostToScan, p)),
    );

    const openPorts = portScanResults.filter((r) => r.status === 'open');

    // Map open ports to potential attack vectors
    type PortInfo = {
      service: string;
      vulnerabilities: { title: string; severity: 'low' | 'medium' | 'high' | 'critical'; description: string; recommendation: string }[];
      attacks: string[];
    };

    const catalog: Record<number, PortInfo> = {
      20: { service: 'FTP-Data', vulnerabilities: [], attacks: [] },
      21: { service: 'FTP', vulnerabilities: [
        { title: 'FTP service exposed', severity: 'high', description: 'FTP transmits credentials in plaintext and is prone to anonymous access or credential reuse.', recommendation: 'Disable FTP or migrate to SFTP/FTPS; enforce strong auth and restrict exposure.' },
      ], attacks: ['Credential sniffing (MITM)', 'Anonymous FTP data exfiltration', 'Brute force on weak accounts'] },
      22: { service: 'SSH', vulnerabilities: [
        { title: 'SSH accessible over the internet', severity: 'medium', description: 'Public SSH is commonly brute-forced; weak ciphers or outdated versions increase risk.', recommendation: 'Enforce key-based auth, disable password login, change default port, employ fail2ban and allow-lists.' },
      ], attacks: ['Brute force login', 'Exploitation of outdated SSH servers', 'Lateral movement post-compromise'] },
      23: { service: 'Telnet', vulnerabilities: [
        { title: 'Telnet service exposed', severity: 'high', description: 'Telnet transmits data in plaintext and is obsolete, enabling credential theft and command execution.', recommendation: 'Disable Telnet and use SSH.' },
      ], attacks: ['Credential sniffing', 'Remote command execution on legacy devices'] },
      25: { service: 'SMTP', vulnerabilities: [
        { title: 'SMTP service exposed', severity: 'medium', description: 'SMTP can be abused for open relay or spoofing if misconfigured.', recommendation: 'Verify no open relay; enforce auth, TLS, and anti-spam controls.' },
      ], attacks: ['Open relay abuse', 'Phishing/spoofing', 'Enumeration of valid users (VRFY/EXPN)'] },
      53: { service: 'DNS', vulnerabilities: [
        { title: 'DNS service exposed', severity: 'medium', description: 'Public DNS can be abused for amplification or zone transfers if misconfigured.', recommendation: 'Restrict recursion; disable AXFR; rate-limit responses.' },
      ], attacks: ['DNS amplification DDoS', 'Zone transfer data leakage (AXFR)'] },
      80: { service: 'HTTP', vulnerabilities: [
        { title: 'HTTP over plaintext', severity: 'medium', description: 'Unencrypted HTTP allows MITM and content tampering.', recommendation: 'Redirect HTTP to HTTPS and enforce HSTS.' },
      ], attacks: ['Session hijacking (MITM)', 'Content injection', 'Exploitation of web app vulns (XSS, SQLi)'] },
      110: { service: 'POP3', vulnerabilities: [
        { title: 'POP3 exposed', severity: 'high', description: 'POP3 transmits credentials in plaintext.', recommendation: 'Disable POP3 or require POP3S and modern auth.' },
      ], attacks: ['Credential sniffing', 'Mailbox data theft'] },
      111: { service: 'RPCbind', vulnerabilities: [], attacks: ['Enumeration of RPC services'] },
      135: { service: 'MS RPC', vulnerabilities: [], attacks: ['Lateral movement on Windows networks', 'DCE/RPC exploitation'] },
      139: { service: 'NetBIOS', vulnerabilities: [], attacks: ['SMB relay', 'Name service spoofing'] },
      143: { service: 'IMAP', vulnerabilities: [
        { title: 'IMAP exposed', severity: 'high', description: 'IMAP transmits credentials in plaintext unless secured.', recommendation: 'Disable IMAP or require IMAPS with strong auth.' },
      ], attacks: ['Credential sniffing', 'Mailbox data theft'] },
      389: { service: 'LDAP', vulnerabilities: [], attacks: ['Anonymous bind info leak', 'Credential harvesting', 'Injection on misconfigured LDAP interfaces'] },
      443: { service: 'HTTPS', vulnerabilities: [
        { title: 'HTTPS service exposed', severity: 'low', description: 'Ensure TLS configuration is modern and secure to prevent downgrade or weak cipher attacks.', recommendation: 'Use modern TLS, disable legacy protocols/ciphers, set HSTS and proper security headers.' },
      ], attacks: ['TLS downgrade (if misconfigured)', 'Web app attacks over HTTPS'] },
      445: { service: 'SMB', vulnerabilities: [], attacks: ['EternalBlue-style exploitation (if unpatched)', 'SMB relay', 'Credential reuse & lateral movement'] },
      465: { service: 'SMTPS', vulnerabilities: [], attacks: ['Misconfig-based relay/spam'] },
      5000: { service: 'HTTP-alt', vulnerabilities: [], attacks: ['Admin panels exposed', 'Weak auth on developer services'] },
      5432: { service: 'PostgreSQL', vulnerabilities: [
        { title: 'PostgreSQL exposed to the internet', severity: 'critical', description: 'Direct DB exposure risks brute force and exploitation.', recommendation: 'Bind to private network; enforce TLS and host-based firewall; use managed access.' },
      ], attacks: ['Brute force', 'Data exfiltration', 'RCE via extensions on misconfig'] },
      587: { service: 'SMTP Submission', vulnerabilities: [], attacks: ['Phishing/spoofing if misconfigured'] },
      5900: { service: 'VNC', vulnerabilities: [], attacks: ['Brute force weak VNC passwords', 'Desktop takeover'] },
      593: { service: 'RPC over HTTP', vulnerabilities: [], attacks: ['Exchange/Outlook exploitation paths'] },
      993: { service: 'IMAPS', vulnerabilities: [], attacks: ['Weak TLS or auth misconfig'] },
      995: { service: 'POP3S', vulnerabilities: [], attacks: ['Weak TLS or auth misconfig'] },
      1433: { service: 'MSSQL', vulnerabilities: [], attacks: ['Brute force', 'xp_cmdshell abuse', 'Data exfiltration'] },
      1521: { service: 'Oracle', vulnerabilities: [], attacks: ['SID brute force', 'TNS poisoning', 'Data exfiltration'] },
      2049: { service: 'NFS', vulnerabilities: [], attacks: ['Unauthorized file mounts', 'Data exfiltration'] },
      2375: { service: 'Docker API', vulnerabilities: [], attacks: ['Remote container control', 'Host takeover'] },
      27017: { service: 'MongoDB', vulnerabilities: [
        { title: 'MongoDB exposed', severity: 'critical', description: 'Historical defaults allowed unauthenticated access leading to mass breaches.', recommendation: 'Enable auth, TLS, and limit network exposure.' },
      ], attacks: ['Unauthenticated DB access', 'Data ransom & destruction'] },
      3306: { service: 'MySQL', vulnerabilities: [
        { title: 'MySQL exposed to the internet', severity: 'critical', description: 'Databases open to the internet are at high risk of brute force and data exfiltration.', recommendation: 'Bind to private network only; require VPN/bastion; enforce strong auth and network ACLs.' },
      ], attacks: ['Brute force', 'Data exfiltration'] },
      3389: { service: 'RDP', vulnerabilities: [
        { title: 'RDP exposed', severity: 'critical', description: 'RDP is a common ransomware entry vector; past vulnerabilities like BlueKeep are severe.', recommendation: 'Remove public exposure; require VPN/bastion; enable Network Level Authentication and MFA.' },
      ], attacks: ['Credential stuffing', 'Exploit known RDP vulns', 'Ransomware deployment'] },
      4000: { service: 'HTTP-alt', vulnerabilities: [], attacks: ['Exposed admin/dev services'] },
      50000: { service: 'Various/proprietary', vulnerabilities: [], attacks: ['Service-specific exploits'] },
      6379: { service: 'Redis', vulnerabilities: [
        { title: 'Redis exposed without auth', severity: 'critical', description: 'Unauthenticated Redis can be used for RCE or data manipulation.', recommendation: 'Require AUTH, bind to localhost/private, and restrict access with firewall.' },
      ], attacks: ['Write authorized_keys for SSH access', 'Crontab persistence', 'RCE via config rewrite'] },
      7001: { service: 'WebLogic', vulnerabilities: [], attacks: ['Remote deserialization exploits'] },
      7002: { service: 'WebLogic SSL', vulnerabilities: [], attacks: ['Remote deserialization exploits over TLS'] },
      8000: { service: 'HTTP-alt', vulnerabilities: [], attacks: ['Exposed dashboards', 'Weak auth'] },
      8080: { service: 'HTTP-alt', vulnerabilities: [
        { title: 'Alternate HTTP port exposed', severity: 'medium', description: 'Often runs admin consoles (e.g., Tomcat, Jenkins) that can be attacked if unauthenticated.', recommendation: 'Restrict exposure; enforce auth; prefer HTTPS with strong headers.' },
      ], attacks: ['Admin console takeover', 'Web app exploitation'] },
      8081: { service: 'HTTP-alt', vulnerabilities: [], attacks: ['Admin/API endpoints exposed'] },
      8088: { service: 'HTTP-alt', vulnerabilities: [], attacks: ['Default dashboards exposed'] },
      8443: { service: 'HTTPS-alt', vulnerabilities: [
        { title: 'Alternate HTTPS port exposed', severity: 'low', description: 'Ensure TLS and auth; admin consoles sometimes run here.', recommendation: 'Restrict access and ensure secure configuration.' },
      ], attacks: ['Admin console over TLS', 'Weak certs/TLS'] },
      8888: { service: 'Jupyter/HTTP-alt', vulnerabilities: [], attacks: ['Unauthenticated notebooks', 'Code execution'] },
      9000: { service: 'SonarQube/HTTP-alt', vulnerabilities: [], attacks: ['Admin takeover of services'] },
      9200: { service: 'Elasticsearch', vulnerabilities: [
        { title: 'Elasticsearch exposed', severity: 'critical', description: 'Unauthenticated Elasticsearch has led to numerous data leaks.', recommendation: 'Require auth, TLS, and bind to private network only.' },
      ], attacks: ['Unauthenticated search/index dump', 'Data ransom'] },
    };

    const portFindings = openPorts.flatMap((p) => (catalog[p.port]?.vulnerabilities ?? []));
    const attackFindings = openPorts.flatMap((p) => (catalog[p.port]?.attacks ?? []).map((a) => ({ port: p.port, service: catalog[p.port]?.service ?? 'unknown', attack: a })));
    const openPortDetails = openPorts.map((p) => ({
      port: p.port,
      service: catalog[p.port]?.service ?? 'unknown',
      vulnerabilities: catalog[p.port]?.vulnerabilities ?? [],
      attacks: catalog[p.port]?.attacks ?? [],
    }));

    // Enhanced security analysis without AI dependency
    const additionalFindings = [];
    
    // Check for common web vulnerabilities
    if (html.includes('eval(') || html.includes('innerHTML')) {
      additionalFindings.push({
        title: 'Potential XSS vulnerability',
        severity: 'high',
        description: 'Code contains potentially dangerous JavaScript patterns.',
        recommendation: 'Sanitize user inputs and avoid eval() or direct innerHTML manipulation.',
      });
    }
    
    if (html.includes('mysql_') || html.includes('SELECT * FROM')) {
      additionalFindings.push({
        title: 'Potential SQL injection vulnerability',
        severity: 'critical',
        description: 'Database query patterns detected in client-side code.',
        recommendation: 'Use parameterized queries and never expose database code to client.',
      });
    }
    
    const url = new URL(targetUrl);
    const isHttps = url.protocol === 'https:';
    
    if (html.includes('password') && !isHttps) {
      additionalFindings.push({
        title: 'Password fields over HTTP',
        severity: 'critical',
        description: 'Password fields detected on non-HTTPS page.',
        recommendation: 'Always use HTTPS for pages containing password fields.',
      });
    }

    return Response.json({
      url: targetUrl,
      status: res.status,
      headers: headersMap,
      hostScanned: hostToScan,
      ports: portScanResults,
      openPorts: openPorts.map((p) => p.port),
      openPortDetails,
      vulnerabilities: portFindings,
      attacks: attackFindings,
      checks: ruleFindings,
      aiFindings: additionalFindings,
      aiUsed: false,
    });
  } catch (error) {
    return Response.json({ error: 'Failed to analyze URL' }, { status: 500 });
  }
}


