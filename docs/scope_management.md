# Scope Management

Every active module must authorize targets through `ScopeManager` before interacting with them.

## Precedence (Fail-Closed)

1. **Invalid / Ambiguous Input**: Empty strings, malformed URLs, embedded `user:pass@` credentials, backslash prefixes, non-numeric/invalid DNS labels, and numeric TLDs are denied.
2. **Explicit Exclusions (`exclusions`)**: Always override wildcard and exact inclusions (`allow: false`).
3. **Third-Party Infrastructure Policy**: External CNAMEs and shared/CDN IPs are denied when `scan_third_party_infrastructure: false`.
4. **Target Rules (`targets`)**:
   - `type: exact`: Matches only the normalized hostname.
   - `type: wildcard`: Matches subdomains strictly on DNS label boundaries (`example.com.evil.com` never matches `example.com`).
5. **Network Scanning (`network_scanning`)**:
   - Disabled by default (`enabled: false`).
   - Requires explicit `authorized_cidrs` (IPv4/IPv6) and `allowed_ports`.
   - UDP (`allow_udp`) and OS detection (`allow_os_detection`) are disabled unless explicitly opted in.
6. **Redirects**: Every HTTP redirect hop is revalidated via `RedirectValidator`; out-of-scope destinations are blocked and never requested.

Every authorization decision is written to `results/scope_audit.jsonl`.

