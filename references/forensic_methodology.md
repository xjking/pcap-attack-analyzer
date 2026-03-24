# Network Forensic Analysis Methodology

This document outlines a systematic approach to analyzing network traffic captures (PCAP files) for security incidents. Follow this methodology to ensure comprehensive and repeatable forensic investigations.

## 1. Preparation Phase

### 1.1 Establish Analysis Environment
- **Tools Required**:
  - `tshark`/`wireshark`: Packet analysis
  - `tcpdump`: Basic capture and filtering
  - Python with libraries: `scapy`, `pyshark`, `dpkt`
  - Text editors and note-taking tools
- **Workspace Setup**:
  - Create dedicated analysis directory
  - Set up version control for findings
  - Document all commands and outputs

### 1.2 Evidence Handling
- **Chain of Custody**:
  - Document when and how PCAP was obtained
  - Calculate hash of PCAP file (MD5, SHA256)
  - Make working copy, never modify original
- **Legal Considerations**:
  - Ensure proper authorization for analysis
  - Understand data privacy regulations
  - Document analysis scope and limitations

## 2. Initial Triage

### 2.1 Basic File Information
```bash
# File information
tshark -r attack.pcap -z io,phs

# Capture duration and size
capinfos attack.pcap

# Verify file integrity
md5sum attack.pcap
sha256sum attack.pcap
```

### 2.2 High-Level Overview
- **Traffic Composition**:
  - Protocols present (HTTP, DNS, TLS, etc.)
  - Top talkers (source/destination IPs)
  - Busiest ports and services
- **Anomaly Detection**:
  - Unusual traffic volumes
  - Unexpected protocols or ports
  - Geographical anomalies (unexpected countries)

### 2.3 Timeline Establishment
- **Capture Timeframe**:
  - Start and end timestamps
  - Timezone considerations
  - Clock synchronization issues
- **Event Correlation**:
  - Align with other logs (system, application)
  - Consider business hours vs off-hours

## 3. Deep Packet Analysis

### 3.1 Protocol Analysis by Layer

#### Layer 2-3 (Data Link & Network)
- **ARP anomalies**: Spoofing, poisoning
- **IP anomalies**: Spoofed addresses, TTL variations
- **ICMP anomalies**: Tunneling, reconnaissance

#### Layer 4 (Transport)
- **TCP anomalies**: Unusual flags, sequence numbers
- **UDP anomalies**: High volume, unusual ports
- **Port analysis**: Expected vs observed services

#### Layer 5-7 (Session, Presentation, Application)
- **HTTP/HTTPS**: Requests, responses, headers
- **DNS**: Queries, responses, TTL values
- **SMTP/POP3/IMAP**: Email traffic analysis
- **SMB/FTP**: File transfer protocols

### 3.2 Encrypted Traffic Analysis
- **TLS/SSL Analysis**:
  - Certificate information
  - Cipher suite negotiation
  - Session resumption attempts
- **Decryption Attempts**:
  - Pre-shared key availability
  - Keylog file generation
  - Perfect Forward Secrecy (PFS) limitations

### 3.3 Payload Analysis
- **File Extraction**:
  - HTTP objects (images, documents, executables)
  - Email attachments
  - FTP transfers
- **Content Inspection**:
  - Strings extraction from packets
  - Hex analysis of suspicious payloads
  - Encoding detection (Base64, hex, rot13)

## 4. Threat Detection & Analysis

### 4.1 Indicator-Based Detection
- **Known IOCs**:
  - IP addresses, domains, URLs from threat feeds
  - File hashes of known malware
  - C2 server fingerprints
- **Signature Matching**:
  - Snort/Suricata rule application
  - YARA rule matching in payloads
  - Custom pattern detection

### 4.2 Anomaly-Based Detection
- **Statistical Anomalies**:
  - Traffic volume deviations
  - Protocol distribution changes
  - Connection pattern abnormalities
- **Behavioral Anomalies**:
  - Unusual user agent strings
  - Non-standard port usage
  - Geographical anomalies

### 4.3 Attack Pattern Recognition
- **Reconnaissance Patterns**:
  - Port scanning, network mapping
  - Vulnerability scanning
  - Service enumeration
- **Exploitation Patterns**:
  - Buffer overflow attempts
  - SQL injection patterns
  - Command injection attempts
- **Persistence Patterns**:
  - Scheduled task creation
  - Service installation
  - Registry modification attempts
- **C2 Patterns**:
  - Beaconing (regular intervals)
  - DNS tunneling
  - Encrypted C2 channels
- **Exfiltration Patterns**:
  - Large outbound transfers
  - Data encoding/encryption
  - Staging and aggregation

## 5. Timeline Reconstruction

### 5.1 Event Chronology
- **Extract Timestamps**:
  - All packets with microsecond precision
  - Application-layer timestamps when available
- **Sequence Reconstruction**:
  - TCP stream reassembly
  - Application session tracking
  - User action sequences

### 5.2 Attack Narrative Development
- **Phase Identification**:
  1. Initial access
  2. Discovery and reconnaissance
  3. Lateral movement
  4. Privilege escalation
  5. Persistence establishment
  6. Objective execution
  7. Covering tracks
- **Causality Analysis**:
  - What led to what
  - Dependencies between events
  - Critical path identification

### 5.3 Visualization
- **Timeline Charts**:
  - Gantt charts of attack phases
  - Source-destination flow diagrams
  - Protocol usage over time
- **Network Graphs**:
  - Node-link diagrams
  - Communication matrix
  - Attack path visualization

## 6. Artifact Collection & Preservation

### 6.1 Evidence Extraction
- **Network Artifacts**:
  - Full packet captures (filtered and unfiltered)
  - Extracted files and payloads
  - Session transcripts (HTTP, FTP, etc.)
- **Metadata Collection**:
  - Flow records (NetFlow, sFlow)
  - DNS query logs
  - Proxy and firewall logs

### 6.2 Malware Analysis Integration
- **Sample Submission**:
  - VirusTotal for reputation check
  - Sandbox analysis (Cuckoo, JoeSandbox)
  - Static and dynamic analysis
- **Indicators Extraction**:
  - File hashes, strings, imports
  - Network IOCs from malware analysis
  - Behavioral patterns

## 7. Reporting & Documentation

### 7.1 Report Structure
- **Executive Summary**:
  - Brief overview of findings
  - Impact assessment
  - Key recommendations
- **Technical Details**:
  - Methodology used
  - Evidence and findings
  - Attack reconstruction
- **Appendices**:
  - Full command outputs
  - Extracted artifacts
  - Timeline details

### 7.2 Findings Presentation
- **Clear Attribution**:
  - What happened
  - How it happened
  - Who was responsible (if known)
  - What was affected
- **Evidence Support**:
  - Direct quotes from traffic
  - Screenshots and visualizations
  - Statistical evidence

### 7.3 Recommendations
- **Immediate Actions**:
  - Containment measures
  - Eradication steps
  - Recovery procedures
- **Long-term Improvements**:
  - Security control enhancements
  - Monitoring and detection improvements
  - Policy and procedure updates

## 8. Tool Reference

### 8.1 Essential Commands

#### File Information
```bash
# Basic statistics
tshark -r file.pcap -z io,phs

# Protocol hierarchy
tshark -r file.pcap -z ptypes,tree

# Top talkers
tshark -r file.pcap -z conv,ip
```

#### Traffic Filtering
```bash
# Filter by protocol
tshark -r file.pcap -Y "http"

# Filter by IP
tshark -r file.pcap -Y "ip.addr == 192.168.1.100"

# Filter by port
tshark -r file.pcap -Y "tcp.port == 80"
```

#### Data Extraction
```bash
# Export HTTP objects
tshark -r file.pcap -Y "http.response" --export-objects http,./output/

# Extract all TCP payloads
tshark -r file.pcap -Y "tcp.payload" -T fields -e tcp.payload > payloads.txt

# Get DNS queries
tshark -r file.pcap -Y "dns" -T fields -e dns.qry.name > dns_queries.txt
```

### 8.2 Python Analysis Snippets

#### Basic PCAP Reading
```python
import pyshark
cap = pyshark.FileCapture('file.pcap')
for packet in cap:
    if hasattr(packet, 'ip'):
        print(packet.ip.src, packet.ip.dst)
```

#### Scapy Analysis
```python
from scapy.all import *
packets = rdpcap('file.pcap')
for pkt in packets:
    if pkt.haslayer(TCP):
        print(pkt[IP].src, pkt[TCP].sport, pkt[IP].dst, pkt[TCP].dport)
```

## 9. Quality Assurance

### 9.1 Analysis Validation
- **Peer Review**: Have another analyst review findings
- **Alternative Tools**: Verify with different analysis tools
- **Hypothesis Testing**: Test alternative explanations

### 9.2 Documentation Standards
- **Command Logging**: Record all analysis commands
- **Evidence Tagging**: Link findings to specific evidence
- **Assumption Documentation**: Note all assumptions made

### 9.3 Continuous Improvement
- **Lessons Learned**: Document analysis challenges
- **Tool Enhancement**: Note needed tool improvements
- **Methodology Refinement**: Update based on experience