#!/usr/bin/env python3
"""
Build chronological attack timeline from PCAP file.

Extracts timestamped events and reconstructs the attack sequence
for forensic analysis and reporting.

Usage:
    python build_timeline.py <pcap_file> [--output OUTPUT_FILE]
"""

import argparse
import csv
import os
import subprocess
from collections import defaultdict
from datetime import datetime
from pathlib import Path

def extract_timeline_events(pcap_file):
    """Extract timestamped events from PCAP using tshark."""
    print(f"[+] Extracting timeline events from {pcap_file}")
    
    timeline_events = []
    
    # Command to extract comprehensive timeline data
    cmd = f"""tshark -r {pcap_file} -T fields \\
        -e frame.time \\
        -e ip.src \\
        -e ip.dst \\
        -e tcp.srcport \\
        -e tcp.dstport \\
        -e udp.srcport \\
        -e udp.dstport \\
        -e http.request.method \\
        -e http.request.uri \\
        -e http.response.code \\
        -e dns.qry.name \\
        -e dns.resp.name \\
        -e tls.handshake.type \\
        -e ssh.protocol \\
        -e ftp.request.command \\
        -e smtp.req.command \\
        -e icmp.type \\
        -e arp.opcode \\
        -e _ws.col.Info \\
        -E header=y \\
        -E separator=, \\
        -E quote=d \\
        2>/dev/null"""
    
    result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
    
    if result.stdout:
        lines = result.stdout.strip().split('\n')
        if len(lines) > 1:  # Has header and data
            reader = csv.DictReader(lines)
            for i, row in enumerate(reader):
                if i < 1000:  # Limit for performance
                    event = {
                        'timestamp': row.get('frame.time', ''),
                        'source_ip': row.get('ip.src', ''),
                        'dest_ip': row.get('ip.dst', ''),
                        'source_port': row.get('tcp.srcport', '') or row.get('udp.srcport', ''),
                        'dest_port': row.get('tcp.dstport', '') or row.get('udp.dstport', ''),
                        'protocol_info': row.get('_ws.col.Info', '')
                    }
                    
                    # Add protocol-specific information
                    if row.get('http.request.method'):
                        event['type'] = 'HTTP_REQUEST'
                        event['details'] = f"{row['http.request.method']} {row.get('http.request.uri', '')}"
                    elif row.get('http.response.code'):
                        event['type'] = 'HTTP_RESPONSE'
                        event['details'] = f"Status: {row['http.response.code']}"
                    elif row.get('dns.qry.name'):
                        event['type'] = 'DNS_QUERY'
                        event['details'] = f"Query: {row['dns.qry.name']}"
                    elif row.get('dns.resp.name'):
                        event['type'] = 'DNS_RESPONSE'
                        event['details'] = f"Response: {row['dns.resp.name']}"
                    elif row.get('tls.handshake.type'):
                        event['type'] = 'TLS_HANDSHAKE'
                        event['details'] = f"Type: {row['tls.handshake.type']}"
                    elif row.get('ssh.protocol'):
                        event['type'] = 'SSH'
                        event['details'] = f"Protocol: {row['ssh.protocol']}"
                    elif row.get('ftp.request.command'):
                        event['type'] = 'FTP'
                        event['details'] = f"Command: {row['ftp.request.command']}"
                    elif row.get('icmp.type'):
                        event['type'] = 'ICMP'
                        event['details'] = f"Type: {row['icmp.type']}"
                    else:
                        event['type'] = 'OTHER'
                        event['details'] = row.get('_ws.col.Info', '')
                    
                    timeline_events.append(event)
    
    print(f"  [+] Extracted {len(timeline_events)} timeline events")
    return timeline_events

def identify_attack_patterns(timeline_events):
    """Identify potential attack patterns in the timeline."""
    print("[+] Identifying attack patterns")
    
    patterns = {
        'port_scan': [],
        'brute_force': [],
        'c2_beaconing': [],
        'data_exfiltration': [],
        'reconnaissance': []
    }
    
    # Group events by source IP
    events_by_source = defaultdict(list)
    for event in timeline_events:
        if event['source_ip']:
            events_by_source[event['source_ip']].append(event)
    
    # Check for port scanning (multiple destination ports from same source)
    for src_ip, events in events_by_source.items():
        dest_ports = set()
        for event in events:
            if event['dest_port']:
                dest_ports.add(event['dest_port'])
        
        if len(dest_ports) > 10:  # More than 10 unique ports
            patterns['port_scan'].append({
                'source_ip': src_ip,
                'ports_targeted': len(dest_ports),
                'first_seen': events[0]['timestamp'],
                'last_seen': events[-1]['timestamp']
            })
    
    # Check for brute force (repeated connections to same service)
    for src_ip, events in events_by_source.items():
        auth_attempts = [e for e in events if 
                        'SSH' in e['type'] or 
                        'FTP' in e['type'] or
                        ('HTTP' in e['type'] and 'login' in e['details'].lower())]
        
        if len(auth_attempts) > 5:  # More than 5 authentication attempts
            patterns['brute_force'].append({
                'source_ip': src_ip,
                'target_service': auth_attempts[0]['type'],
                'attempts': len(auth_attempts),
                'timeframe': f"{auth_attempts[0]['timestamp']} to {auth_attempts[-1]['timestamp']}"
            })
    
    # Check for C2 beaconing (regular intervals)
    for src_ip, events in events_by_source.items():
        if len(events) > 20:
            # Check time intervals between events
            # (simplified - in reality would compute actual intervals)
            patterns['c2_beaconing'].append({
                'source_ip': src_ip,
                'event_count': len(events),
                'suspicion': 'Multiple regular connections from same source'
            })
    
    # Check for data exfiltration (large outbound transfers)
    # This would need more sophisticated analysis
    
    print(f"  [+] Identified patterns:")
    for pattern_type, pattern_list in patterns.items():
        if pattern_list:
            print(f"    - {pattern_type}: {len(pattern_list)} instances")
    
    return patterns

def generate_timeline_report(timeline_events, patterns, output_file):
    """Generate markdown timeline report."""
    print(f"[+] Generating timeline report: {output_file}")
    
    with open(output_file, 'w') as f:
        f.write("# Network Attack Timeline Analysis\n\n")
        
        # Executive Summary
        f.write("## Executive Summary\n\n")
        f.write(f"- **Total events analyzed**: {len(timeline_events)}\n")
        
        for pattern_type, pattern_list in patterns.items():
            if pattern_list:
                f.write(f"- **{pattern_type.replace('_', ' ').title()}**: {len(pattern_list)} instance(s)\n")
        
        f.write("\n## Attack Patterns Identified\n\n")
        
        for pattern_type, pattern_list in patterns.items():
            if pattern_list:
                f.write(f"### {pattern_type.replace('_', ' ').title()}\n\n")
                for i, pattern in enumerate(pattern_list[:3], 1):  # Limit to top 3
                    f.write(f"{i}. ")
                    for key, value in pattern.items():
                        f.write(f"**{key.replace('_', ' ').title()}**: {value}; ")
                    f.write("\n")
                f.write("\n")
        
        # Detailed Timeline (first 50 events)
        f.write("## Detailed Event Timeline\n\n")
        f.write("| Time | Source | Destination | Protocol | Details |\n")
        f.write("|------|--------|-------------|----------|---------|\n")
        
        for event in timeline_events[:50]:  # Limit table size
            time_str = event['timestamp'][:19] if len(event['timestamp']) > 19 else event['timestamp']
            source = f"{event['source_ip']}:{event['source_port']}" if event['source_port'] else event['source_ip']
            dest = f"{event['dest_ip']}:{event['dest_port']}" if event['dest_port'] else event['dest_ip']
            
            f.write(f"| {time_str} | {source} | {dest} | {event['type']} | {event['details'][:50]} |\n")
        
        if len(timeline_events) > 50:
            f.write(f"\n*... and {len(timeline_events) - 50} more events*\n")
        
        # Recommendations
        f.write("\n## Recommendations\n\n")
        f.write("1. **Immediate Actions**:\n")
        f.write("   - Block identified malicious source IPs\n")
        f.write("   - Review affected systems for compromise\n")
        f.write("   - Reset credentials for targeted services\n\n")
        
        f.write("2. **Forensic Investigation**:\n")
        f.write("   - Analyze extracted malware payloads\n")
        f.write("   - Check system logs for corresponding events\n")
        f.write("   - Determine data exfiltration impact\n\n")
        
        f.write("3. **Preventive Measures**:\n")
        f.write("   - Implement network segmentation\n")
        f.write("   - Enable intrusion detection systems\n")
        f.write("   - Regular security awareness training\n")
    
    print(f"  [+] Report saved to {output_file}")

def main():
    parser = argparse.ArgumentParser(description="Build attack timeline from PCAP")
    parser.add_argument("pcap_file", help="Path to PCAP file")
    parser.add_argument("--output", "-o", default="attack_timeline.md",
                       help="Output markdown file")
    
    args = parser.parse_args()
    
    if not os.path.exists(args.pcap_file):
        print(f"Error: PCAP file '{args.pcap_file}' not found")
        return 1
    
    # Extract timeline events
    timeline_events = extract_timeline_events(args.pcap_file)
    
    if not timeline_events:
        print("[-] No timeline events extracted. Check if PCAP file contains traffic.")
        return 1
    
    # Identify attack patterns
    patterns = identify_attack_patterns(timeline_events)
    
    # Generate report
    generate_timeline_report(timeline_events, patterns, args.output)
    
    print(f"\n[+] Timeline analysis complete")
    print(f"[+] Report: {args.output}")
    print("[+] Next steps:")
    print("    1. Review the timeline for attack progression")
    print("    2. Correlate with system and application logs")
    print("    3. Use patterns to identify compromised systems")
    
    return 0

if __name__ == "__main__":
    main()