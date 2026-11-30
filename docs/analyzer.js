// Interprets port-scan JSON (as produced by portscan.py --json) and rates exposure.
(function (root) {
  const INFO = {
    21:  { svc: "FTP", risk: "high",   why: "Sends usernames and passwords in clear text.", fix: "Replace with SFTP (SSH) or FTPS. Disable anonymous login." },
    22:  { svc: "SSH", risk: "low",    why: "Encrypted remote login. Safe when hardened, but a constant brute-force target.", fix: "Use key-based auth, disable root login and passwords, consider fail2ban." },
    23:  { svc: "Telnet", risk: "high", why: "Completely unencrypted remote shell.", fix: "Disable Telnet and use SSH." },
    25:  { svc: "SMTP", risk: "medium", why: "Mail relay. Open relays get abused for spam.", fix: "Require authentication, disable open relay, enable TLS." },
    53:  { svc: "DNS", risk: "medium", why: "Open resolvers can be abused for amplification attacks.", fix: "Restrict recursion to internal clients." },
    80:  { svc: "HTTP", risk: "low",  why: "Unencrypted web traffic.", fix: "Redirect to HTTPS and send HSTS headers." },
    110: { svc: "POP3", risk: "medium", why: "Plain-text mail retrieval.", fix: "Use POP3S (995) or IMAPS (993)." },
    135: { svc: "MSRPC", risk: "high", why: "Windows RPC. Heavily targeted by worms.", fix: "Block at the firewall; never expose to the internet." },
    139: { svc: "NetBIOS", risk: "high", why: "Legacy Windows file sharing and info leaks.", fix: "Disable NetBIOS over TCP/IP; firewall it." },
    143: { svc: "IMAP", risk: "medium", why: "Plain-text mail access.", fix: "Use IMAPS (993)." },
    443: { svc: "HTTPS", risk: "low", why: "Encrypted web traffic. Expected for web servers.", fix: "Keep TLS 1.2+ only and renew certificates." },
    445: { svc: "SMB", risk: "high", why: "Windows file sharing. Common ransomware entry point (EternalBlue).", fix: "Never expose to the internet. Patch and restrict to the LAN." },
    1433: { svc: "MSSQL", risk: "high", why: "Database should not be reachable from outside.", fix: "Bind to localhost or a private network; firewall it." },
    3306: { svc: "MySQL", risk: "high", why: "Database should not be reachable from outside.", fix: "Bind to 127.0.0.1; use a VPN or SSH tunnel." },
    3389: { svc: "RDP", risk: "high", why: "Heavily brute-forced; frequent ransomware entry.", fix: "Put behind a VPN, enable NLA and MFA, never expose directly." },
    5432: { svc: "PostgreSQL", risk: "high", why: "Database should not be reachable from outside.", fix: "Set listen_addresses to localhost; restrict pg_hba.conf." },
    5900: { svc: "VNC", risk: "high", why: "Remote desktop, often with weak passwords.", fix: "Tunnel over SSH or put behind a VPN." },
    6379: { svc: "Redis", risk: "high", why: "Frequently has no authentication at all.", fix: "Bind to localhost and set requirepass." },
    8080: { svc: "HTTP-alt", risk: "medium", why: "Often an admin panel or dev server.", fix: "Confirm what runs here; restrict or remove." },
    27017: { svc: "MongoDB", risk: "high", why: "Often exposed with no authentication.", fix: "Enable auth and bind to a private interface." },
  };
  const WEIGHT = { low: 5, medium: 15, high: 30, unknown: 10 };

  function explain(entry) {
    const known = INFO[entry.port];
    const risk = known ? known.risk : "unknown";
    return {
      port: entry.port,
      service: known ? known.svc : entry.service && entry.service !== "unknown" ? entry.service : "unknown",
      risk,
      why: known ? known.why : "Unrecognised service. Find out what is listening and whether it needs to be reachable.",
      fix: known ? known.fix : "Identify the process; close the port if it is not required.",
      banner: entry.banner || "",
    };
  }

  function parse(text) {
    let data;
    try { data = JSON.parse(text); } catch (e) { throw new Error("That is not valid JSON. Paste the output of: python portscan.py <host> --json"); }
    if (!data || typeof data !== "object" || !Array.isArray(data.open)) throw new Error('JSON must contain an "open" list, as produced by portscan.py --json.');
    for (const o of data.open) {
      if (!o || !Number.isInteger(o.port) || o.port < 1 || o.port > 65535) throw new Error("Every open entry needs a valid port number (1-65535).");
    }
    return data;
  }

  function analyze(data) {
    const items = data.open.map(explain).sort((a, b) => a.port - b.port);
    const raw = items.reduce((s, i) => s + WEIGHT[i.risk], 0);
    const score = Math.min(100, raw);
    const level = items.length === 0 ? "none" : score >= 60 ? "critical" : score >= 30 ? "elevated" : "low";
    return {
      target: data.target || "unknown", ip: data.ip || "", scanned: data.scanned || 0,
      seconds: data.seconds || 0, items, score, level,
      counts: {
        high: items.filter((i) => i.risk === "high").length,
        medium: items.filter((i) => i.risk === "medium").length,
        low: items.filter((i) => i.risk === "low").length,
        unknown: items.filter((i) => i.risk === "unknown").length,
      },
    };
  }
  root.PortAnalyzer = { parse, analyze, explain, INFO };
})(typeof window !== "undefined" ? window : globalThis);
