# Common Network Attack Patterns

This reference document details common attack patterns observable in network traffic (PCAP files). Use this to identify and categorize malicious activity during forensic analysis.

## 1. Reconnaissance & Scanning

### Port Scanning
- **Pattern**: Sequential SYN packets to multiple ports from same source
- **tshark filter**: `tcp.flags.syn==1 and tcp.flags.ack==0`
- **Indicators**:
  - High count of SYN packets to closed ports
  - Rapid succession of connection attempts
  - Scans across wide port ranges (1-1024, or all 65535)

### Network Mapping
- **Pattern**: ICMP Echo Request (ping) to multiple hosts
- **tshark filter**: `icmp.type == 8`
- **Indicators**:
  - ICMP to sequential IP addresses
  - Large subnet sweeps (e.g., 192.168.1.1-254)

### Service Fingerprinting
- **Pattern**: Unusual TCP flag combinations or malformed packets
- **Indicators**:
  - FIN scans (TCP FIN flag set)
  - Xmas scans (FIN, PSH, URG flags)
  - NULL scans (no flags set)

## 2. Exploitation & Initial Access

### Buffer Overflow Attacks
- **Pattern**: Exceptionally long fields in protocols
- **Protocols**: HTTP, SMTP, FTP, DNS
- **Indicators**:
  - HTTP requests with extremely long URIs or headers
  - SMTP commands with oversized parameters
  - FTP commands with buffer overflow attempts

### SQL Injection
- **Pattern**: SQL keywords in HTTP requests
- **tshark filter**: `http.request.uri matches "(union|select|insert|drop|delete|update|--|#|/\\*)"`
- **Indicators**:
  - `UNION SELECT` in URL parameters
  - SQL comments (`--`, `#`, `/* */`) in requests
  - Database error messages in HTTP responses

### Command Injection
- **Pattern**: System commands in HTTP parameters
- **Indicators**:
  - Semicolons, pipes, backticks in URLs
  - Common commands: `ls`, `cat`, `id`, `whoami`, `netstat`
  - Attempts to spawn shells: `bash`, `sh`, `cmd.exe`

## 3. Malware Delivery & Execution

### Drive-by Downloads
- **Pattern**: Malicious iframes or redirects in HTTP traffic
- **Indicators**:
  - `<iframe>` tags pointing to suspicious domains
  - JavaScript redirects to exploit kits
  - Multiple rapid HTTP redirections (302 responses)

### Malicious Document Downloads
- **Pattern**: Office documents with macros or embedded exploits
- **File types**: `.doc`, `.docx`, `.xls`, `.xlsx`, `.pdf`, `.rtf`
- **Indicators**:
  - Documents from untrusted sources
  - Documents with embedded OLE objects
  - PDFs with JavaScript or embedded files

### Exploit Kit Traffic
- **Pattern**: Characteristic HTTP requests to exploit kits
- **Known kits**: Angler, Neutrino, Rig, Magnitude
- **Indicators**:
  - Specific URI patterns (e.g., `/gate.php`, `/load.php`)
  - Flash or Java applet downloads
  - Heap spray patterns in HTTP responses

## 4. Command & Control (C2)

### Beaconing
- **Pattern**: Regular, periodic connections to C2 server
- **Timing**: Every 5, 10, 30, or 60 seconds
- **Indicators**:
  - Consistent time intervals between connections
  - Small, consistent packet sizes
  - Encryption or encoding of C2 traffic

### DNS Tunneling
- **Pattern**: Data exfiltration or C2 via DNS queries
- **Indicators**:
  - Unusually long DNS hostnames
  - High volume of TXT or NULL record queries
  - DNS queries to domains with random-looking subdomains
  - Base64 or hex-encoded data in hostnames

### HTTP C2 Channels
- **Pattern**: C2 communications disguised as normal web traffic
- **Methods**: POST data, cookie values, HTTP headers
- **Indicators**:
  - Regular POST requests with encrypted/encoded data
  - Unusual User-Agent strings
  - Cookie values that change regularly (command updates)
  - HTTP 404 responses used as acknowledgments

## 5. Data Exfiltration

### Data Over Common Protocols
- **Protocols**: HTTP, HTTPS, DNS, ICMP, SMTP
- **HTTP Indicators**:
  - Large POST requests to external servers
  - Unusual file uploads to cloud storage
  - Base64-encoded data in URLs or POST bodies

### DNS Data Exfiltration
- **Pattern**: Data encoded in DNS queries
- **Indicators**:
  - Sequential DNS queries with encoded data
  - Queries for non-existent domains (NXDOMAIN)
  - TXT records containing data

### Tunneling Protocols
- **Pattern**: Encapsulation of other protocols
- **Common tunnels**: SSH, VPN, RDP over unusual ports
- **Indicators**:
  - SSH on non-standard ports (not 22)
  - Encrypted traffic to VPS or cloud providers
  - High entropy in packet payloads (encryption)

## 6. Denial of Service (DoS/DDoS)

### Volumetric Attacks
- **Pattern**: High packet rate from multiple sources
- **Types**: UDP floods, ICMP floods, amplification attacks
- **Indicators**:
  - Extremely high packets per second (PPS)
  - Traffic from spoofed source IPs
  - DNS/NTP amplification (small query, large response)

### Protocol Attacks
- **Pattern**: Exploitation of protocol weaknesses
- **Types**: SYN floods, HTTP floods, Slowloris
- **SYN Flood Indicators**:
  - Many half-open connections (SYN without SYN-ACK)
  - SYN packets to random ports
  - Lack of follow-up ACK packets

### Application Layer Attacks
- **Pattern**: Resource exhaustion at application level
- **Types**: HTTP POST floods, XML-RPC pingbacks
- **Indicators**:
  - Legitimate-looking but resource-intensive requests
  - Many requests to dynamic pages (search, login)
  - Cache-busting techniques (random URL parameters)

## Analysis Techniques

### Timeline Analysis
1. Extract timestamps for all packets
2. Identify attack phases: reconnaissance, exploitation, C2, exfiltration
3. Map source-destination relationships over time

### Protocol Anomaly Detection
1. Establish baseline for normal traffic
2. Look for deviations in packet sizes, timing, protocols
3. Check for protocol violations or malformed packets

### Behavioral Analysis
1. Identify communication patterns
2. Look for automated vs human behavior
3. Detect beaconing, data staging, exfiltration

### Correlation with Threat Intelligence
1. Check IOCs against threat feeds
2. Look for known malicious IPs, domains, URLs
3. Identify malware families by C2 patterns

## Recommended tshark Commands

### For Scanning Detection
```bash
# SYN scans
tshark -r file.pcap -Y "tcp.flags.syn==1 and tcp.flags.ack==0" -z io,stat

# ICMP sweeps
tshark -r file.pcap -Y "icmp.type == 8" -T fields -e ip.src | sort | uniq -c | sort -nr
```

### For C2 Detection
```bash
# Beaconing detection (time between connections)
tshark -r file.pcap -Y "tcp" -T fields -e frame.time_relative -e ip.src -e ip.dst

# DNS beaconing
tshark -r file.pcap -Y "dns" -T fields -e frame.time -e dns.qry.name | head -50
```

### For Data Exfiltration
```bash
# Large outbound transfers
tshark -r file.pcap -Y "tcp.len > 10000" -T fields -e ip.src -e ip.dst -e tcp.len

# Base64 in HTTP
tshark -r file.pcap -Y "http contains \"==\" or http contains \"/\"" | head -20
```