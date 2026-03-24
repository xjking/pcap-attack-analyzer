#!/usr/bin/env python3
"""
Extract Indicators of Compromise (IOCs) from PCAP files.

Identifies IP addresses, domains, URLs, hashes, and other artifacts
that can be used for threat intelligence and hunting.

Usage:
    python ioc_extractor.py <pcap_file> [--output OUTPUT_FILE]
"""

import argparse
import hashlib
import ipaddress
import os
import re
import subprocess
import urllib.parse
from collections import Counter, defaultdict
from pathlib import Path

def is_private_ip(ip_str):
    """Check if IP address is private/RFC1918."""
    try:
        ip = ipaddress.ip_address(ip_str)
        return ip.is_private
    except ValueError:
        return False

def is_suspicious_domain(domain):
    """Heuristic check for suspicious domain names."""
    if not domain:
        return False
    
    domain_lower = domain.lower()
    
    # Check for dynamic DNS providers
    dynamic_dns_keywords = [
        'dyndns', 'no-ip', 'ddns', 'dynu', 'freedns', 'changeip',
        'duckdns', 'hopto', 'myftp', 'serveminecraft', 'zapto'
    ]
    
    for keyword in dynamic_dns_keywords:
        if keyword in domain_lower:
            return True
    
    # Check for hex or encoded-looking subdomains
    hex_pattern = r'^[0-9a-f]{8,}'
    if re.match(hex_pattern, domain_lower.split('.')[0]):
        return True
    
    # Very long domain names can be suspicious
    if len(domain) > 50:
        return True
    
    return False

def extract_iocs_from_pcap(pcap_file):
    """Extract IOCs from PCAP using tshark."""
    print(f"[+] Extracting IOCs from {pcap_file}")
    
    iocs = {
        'ips': defaultdict(list),
        'domains': defaultdict(list),
        'urls': [],
        'user_agents': [],
        'hashes': [],
        'suspicious_artifacts': []
    }
    
    # Extract IP addresses and their roles
    print("  [+] Extracting IP addresses...")
    cmd = f"tshark -r {pcap_file} -T fields -e ip.src -e ip.dst 2>/dev/null"
    result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
    
    all_ips = []
    for line in result.stdout.strip().split('\n'):
        if line:
            parts = line.split()
            if len(parts) >= 2:
                src, dst = parts[0], parts[1]
                if src:
                    iocs['ips'][src].append('source')
                    all_ips.append(src)
                if dst:
                    iocs['ips'][dst].append('destination')
                    all_ips.append(dst)
    
    # Count IP frequencies
    ip_counter = Counter(all_ips)
    suspicious_ips = []
    
    for ip, count in ip_counter.most_common(20):
        if count > 100 and not is_private_ip(ip):  # High frequency, not private
            iocs['suspicious_artifacts'].append(f"High-frequency IP: {ip} ({count} packets)")
            suspicious_ips.append(ip)
    
    # Extract DNS queries
    print("  [+] Extracting DNS queries...")
    cmd = f"tshark -r {pcap_file} -Y 'dns' -T fields -e dns.qry.name 2>/dev/null"
    result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
    
    for domain in result.stdout.strip().split('\n'):
        if domain and domain not in iocs['domains']:
            iocs['domains'][domain] = []
            
            if is_suspicious_domain(domain):
                iocs['suspicious_artifacts'].append(f"Suspicious domain: {domain}")
    
    # Extract HTTP URLs and User-Agents
    print("  [+] Extracting HTTP artifacts...")
    
    # URLs
    cmd = f"tshark -r {pcap_file} -Y 'http.request' -T fields -e http.request.full_uri 2>/dev/null"
    result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
    
    for url in result.stdout.strip().split('\n'):
        if url:
            iocs['urls'].append(url)
            
            # Parse URL for additional IOCs
            try:
                parsed = urllib.parse.urlparse(url)
                if parsed.netloc and parsed.netloc not in iocs['domains']:
                    iocs['domains'][parsed.netloc] = []
            except:
                pass
    
    # User-Agents
    cmd = f"tshark -r {pcap_file} -Y 'http.user_agent' -T fields -e http.user_agent 2>/dev/null"
    result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
    
    for ua in result.stdout.strip().split('\n'):
        if ua:
            iocs['user_agents'].append(ua)
            
            # Check for suspicious User-Agents
            suspicious_ua_patterns = [
                'sqlmap', 'nikto', 'nmap', 'metasploit', 'curl',
                'wget', 'python-requests', 'Go-http-client',
                'Mozilla/4.0 (compatible; MSIE 6.0; Windows NT 5.1)'
            ]
            
            for pattern in suspicious_ua_patterns:
                if pattern.lower() in ua.lower():
                    iocs['suspicious_artifacts'].append(f"Suspicious User-Agent: {ua[:100]}")
                    break
    
    # Extract file hashes from HTTP objects
    print("  [+] Extracting file artifacts...")
    
    # Create temp directory for exported objects
    temp_dir = Path("temp_http_objects")
    temp_dir.mkdir(exist_ok=True)
    
    cmd = f"tshark -r {pcap_file} -Y 'http.response' --export-objects 'http,{temp_dir}/' 2>/dev/null"
    subprocess.run(cmd, shell=True, capture_output=True)
    
    for file_path in temp_dir.glob("**/*"):
        if file_path.is_file():
            try:
                with open(file_path, 'rb') as f:
                    file_data = f.read()
                    
                    if file_data:
                        md5 = hashlib.md5(file_data).hexdigest()
                        sha1 = hashlib.sha1(file_data).hexdigest()
                        sha256 = hashlib.sha256(file_data).hexdigest()
                        
                        iocs['hashes'].append({
                            'filename': file_path.name,
                            'size': len(file_data),
                            'md5': md5,
                            'sha1': sha1,
                            'sha256': sha256,
                            'path': str(file_path)
                        })
            except:
                continue
    
    # Clean up temp directory
    import shutil
    shutil.rmtree(temp_dir, ignore_errors=True)
    
    print(f"  [+] Extracted {len(iocs['ips'])} unique IPs, {len(iocs['domains'])} domains, "
          f"{len(iocs['urls'])} URLs, {len(iocs['user_agents'])} User-Agents")
    
    return iocs

def generate_ioc_report(iocs, output_file):
    """Generate IOC report in markdown format."""
    print(f"[+] Generating IOC report: {output_file}")
    
    with open(output_file, 'w') as f:
        f.write("# Indicators of Compromise (IOCs) Report\n\n")
        
        # Summary
        f.write("## Summary\n\n")
        f.write(f"- **Unique IP Addresses**: {len(iocs['ips'])}\n")
        f.write(f"- **Domains**: {len(iocs['domains'])}\n")
        f.write(f"- **URLs**: {len(iocs['urls'])}\n")
        f.write(f"- **User Agents**: {len(iocs['user_agents'])}\n")
        f.write(f"- **File Hashes**: {len(iocs['hashes'])}\n")
        f.write(f"- **Suspicious Artifacts**: {len(iocs['suspicious_artifacts'])}\n\n")
        
        # Suspicious Artifacts
        if iocs['suspicious_artifacts']:
            f.write("## Suspicious Artifacts\n\n")
            for artifact in iocs['suspicious_artifacts'][:20]:  # Limit to top 20
                f.write(f"- {artifact}\n")
            f.write("\n")
        
        # IP Addresses (top 20 non-private)
        f.write("## IP Addresses (Top 20 Non-Private)\n\n")
        f.write("| IP Address | Type | Note |\n")
        f.write("|------------|------|------|\n")
        
        ip_list = []
        for ip, types in iocs['ips'].items():
            if not is_private_ip(ip):
                ip_list.append((ip, types))
        
        for ip, types in ip_list[:20]:
            note = ""
            if 'source' in types and 'destination' in types:
                note = "Both source and destination"
            elif 'source' in types:
                note = "Source only"
            else:
                note = "Destination only"
            
            f.write(f"| {ip} | {', '.join(types)} | {note} |\n")
        
        # Domains (suspicious first)
        if iocs['domains']:
            f.write("\n## Domains\n\n")
            
            suspicious_domains = []
            normal_domains = []
            
            for domain in iocs['domains'].keys():
                if is_suspicious_domain(domain):
                    suspicious_domains.append(domain)
                else:
                    normal_domains.append(domain)
            
            if suspicious_domains:
                f.write("### Suspicious Domains\n\n")
                for domain in suspicious_domains[:20]:
                    f.write(f"- `{domain}`\n")
                f.write("\n")
            
            if normal_domains:
                f.write("### Other Domains\n\n")
                for domain in normal_domains[:30]:
                    f.write(f"- `{domain}`\n")
                f.write("\n")
        
        # URLs
        if iocs['urls']:
            f.write("## URLs\n\n")
            for url in iocs['urls'][:30]:  # Limit to top 30
                f.write(f"- `{url}`\n")
            f.write("\n")
        
        # User Agents
        if iocs['user_agents']:
            f.write("## User Agents\n\n")
            for ua in iocs['user_agents'][:20]:
                f.write(f"- `{ua}`\n")
            f.write("\n")
        
        # File Hashes
        if iocs['hashes']:
            f.write("## File Hashes\n\n")
            f.write("| Filename | Size | MD5 | SHA1 | SHA256 |\n")
            f.write("|----------|------|-----|------|--------|\n")
            
            for file_info in iocs['hashes'][:15]:  # Limit to top 15
                f.write(f"| {file_info['filename']} | {file_info['size']} | "
                       f"{file_info['md5']} | {file_info['sha1'][:16]}... | "
                       f"{file_info['sha256'][:16]}... |\n")
            
            if len(iocs['hashes']) > 15:
                f.write(f"\n*... and {len(iocs['hashes']) - 15} more file hashes*\n")
        
        # IOC Format for Threat Intelligence
        f.write("\n## IOC Formats for Sharing\n\n")
        f.write("### STIX 2.0 Format (Example)\n")
        f.write("```json\n")
        f.write('{\n')
        f.write('  "type": "bundle",\n')
        f.write('  "objects": [\n')
        
        # Add example IP IOC
        if iocs['ips']:
            ip = list(iocs['ips'].keys())[0]
            f.write('    {\n')
            f.write(f'      "type": "ipv4-addr",\n')
            f.write(f'      "value": "{ip}"\n')
            f.write('    }\n')
        
        f.write('  ]\n')
        f.write('}\n')
        f.write('```\n\n')
        
        f.write("### YARA Rule (Example)\n")
        f.write("```yara\n")
        f.write('rule Suspicious_Network_Activity\n')
        f.write('{\n')
        f.write('    meta:\n')
        f.write('        description = "Detects suspicious network artifacts"\n')
        f.write('        author = "pcap-attack-analyzer"\n')
        f.write('    strings:\n')
        
        # Add example strings from suspicious artifacts
        if iocs['suspicious_artifacts']:
            for i, artifact in enumerate(iocs['suspicious_artifacts'][:3], 1):
                # Extract key part for YARA string
                if 'domain' in artifact:
                    domain = artifact.split(': ')[-1]
                    f.write(f'        $s{i} = "{domain}" ascii\n')
        
        f.write('    condition:\n')
        f.write('        any of them\n')
        f.write('}\n')
        f.write('```\n')
    
    print(f"  [+] Report saved to {output_file}")

def main():
    parser = argparse.ArgumentParser(description="Extract IOCs from PCAP files")
    parser.add_argument("pcap_file", help="Path to PCAP file")
    parser.add_argument("--output", "-o", default="ioc_report.md",
                       help="Output markdown file")
    
    args = parser.parse_args()
    
    if not os.path.exists(args.pcap_file):
        print(f"Error: PCAP file '{args.pcap_file}' not found")
        return 1
    
    # Extract IOCs
    iocs = extract_iocs_from_pcap(args.pcap_file)
    
    # Generate report
    generate_ioc_report(iocs, args.output)
    
    print(f"\n[+] IOC extraction complete")
    print(f"[+] Report: {args.output}")
    print("[+] Next steps:")
    print("    1. Share IOCs with threat intelligence platforms")
    print("    2. Add to blocklists and SIEM rules")
    print("    3. Search for these IOCs in other network logs")
    print("    4. Submit file hashes to VirusTotal")
    
    return 0

if __name__ == "__main__":
    main()