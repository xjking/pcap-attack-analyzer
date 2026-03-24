#!/usr/bin/env python3
"""
Attempt to decrypt encrypted traffic in PCAP files.

Supports TLS/SSL decryption with pre-shared keys or keylog files.
Requires tshark with decryption capabilities.

Usage:
    python decrypt_traffic.py <pcap_file> [--key-file KEY_FILE] [--keylog-file KEYLOG_FILE]
"""

import argparse
import os
import subprocess
import tempfile
from pathlib import Path

def check_tshark_version():
    """Check if tshark is available and supports decryption."""
    try:
        result = subprocess.run(['tshark', '--version'], capture_output=True, text=True)
        if 'Wireshark' in result.stdout:
            print(f"[+] tshark found: {result.stdout.split()[2]}")
            return True
    except FileNotFoundError:
        print("[-] tshark not found. Install with 'brew install wireshark' or 'apt install tshark'")
        return False
    return False

def attempt_decryption(pcap_file, key_file=None, keylog_file=None):
    """Attempt to decrypt traffic using various methods."""
    print(f"[*] Attempting decryption of {pcap_file}")
    
    decrypted_files = []
    
    # Method 1: RSA private key
    if key_file and os.path.exists(key_file):
        print(f"[+] Trying RSA private key: {key_file}")
        output_file = f"{pcap_file}.decrypted_rsa.pcap"
        cmd = f"tshark -r {pcap_file} -o 'ssl.keylog_file:{key_file}' -w {output_file} 2>&1"
        
        result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
        if os.path.exists(output_file) and os.path.getsize(output_file) > 0:
            print(f"  [+] Success: Saved to {output_file}")
            decrypted_files.append(output_file)
        else:
            print(f"  [-] Failed: {result.stderr[:200]}")
            if os.path.exists(output_file):
                os.remove(output_file)
    
    # Method 2: TLS keylog file
    if keylog_file and os.path.exists(keylog_file):
        print(f"[+] Trying TLS keylog file: {keylog_file}")
        output_file = f"{pcap_file}.decrypted_keylog.pcap"
        cmd = f"tshark -r {pcap_file} -o 'tls.keylog_file:{keylog_file}' -w {output_file} 2>&1"
        
        result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
        if os.path.exists(output_file) and os.path.getsize(output_file) > 0:
            print(f"  [+] Success: Saved to {output_file}")
            decrypted_files.append(output_file)
        else:
            print(f"  [-] Failed: {result.stderr[:200]}")
            if os.path.exists(output_file):
                os.remove(output_file)
    
    # Method 3: Try default SSL debug file
    if not key_file and not keylog_file:
        print("[+] Trying to identify encrypted streams without keys")
        
        # List SSL/TLS streams
        cmd = f"tshark -r {pcap_file} -Y 'ssl' -T fields -e tcp.stream 2>/dev/null | sort -u"
        result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
        
        streams = [s.strip() for s in result.stdout.split('\n') if s.strip()]
        if streams:
            print(f"  [+] Found {len(streams)} SSL/TLS streams:")
            for stream in streams[:10]:  # Limit output
                cmd = f"tshark -r {pcap_file} -Y 'tcp.stream eq {stream}' -T fields -e ip.src -e ip.dst -e tcp.srcport -e tcp.dstport 2>/dev/null | head -1"
                stream_info = subprocess.run(cmd, shell=True, capture_output=True, text=True).stdout.strip()
                print(f"    - Stream {stream}: {stream_info}")
        
        # Check for common encrypted protocols
        protocols = ['ssl', 'tls', 'https', 'ssh']
        for proto in protocols:
            cmd = f"tshark -r {pcap_file} -Y '{proto}' 2>/dev/null | wc -l"
            result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
            count = result.stdout.strip()
            if count.isdigit() and int(count) > 0:
                print(f"  [+] Found {count} {proto.upper()} packets")
    
    return decrypted_files

def analyze_decrypted_traffic(decrypted_file):
    """Analyze successfully decrypted traffic."""
    if not decrypted_file or not os.path.exists(decrypted_file):
        return
    
    print(f"\n[+] Analyzing decrypted traffic: {decrypted_file}")
    
    # Extract HTTP from decrypted traffic
    cmd = f"tshark -r {decrypted_file} -Y 'http' -T fields -e http.request.method -e http.request.uri -e http.host 2>/dev/null | head -20"
    result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
    
    if result.stdout.strip():
        print("  [+] HTTP requests found in decrypted traffic:")
        for line in result.stdout.strip().split('\n'):
            if line:
                print(f"    - {line}")
    else:
        print("  [-] No HTTP traffic found in decrypted capture")
    
    # Look for POST data (might contain exfiltrated data)
    cmd = f"tshark -r {decrypted_file} -Y 'http.request.method == POST' -T fields -e http.file_data 2>/dev/null | head -5"
    result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
    
    if result.stdout.strip():
        print("  [+] POST data found (potential exfiltration):")
        for i, line in enumerate(result.stdout.strip().split('\n')[:3]):
            preview = line[:100] + "..." if len(line) > 100 else line
            print(f"    - POST {i+1}: {preview}")

def main():
    parser = argparse.ArgumentParser(description="Decrypt encrypted traffic in PCAP files")
    parser.add_argument("pcap_file", help="Path to PCAP file")
    parser.add_argument("--key-file", "-k", help="RSA private key file for decryption")
    parser.add_argument("--keylog-file", "-l", help="TLS keylog file (from browser or client)")
    parser.add_argument("--output-dir", "-o", default="decrypted_output", 
                       help="Output directory for decrypted files")
    
    args = parser.parse_args()
    
    if not os.path.exists(args.pcap_file):
        print(f"Error: PCAP file '{args.pcap_file}' not found")
        return 1
    
    # Check for tshark
    if not check_tshark_version():
        return 1
    
    # Create output directory
    output_dir = Path(args.output_dir)
    output_dir.mkdir(exist_ok=True)
    
    # Change to output directory for file creation
    original_dir = os.getcwd()
    os.chdir(output_dir)
    
    try:
        # Attempt decryption
        decrypted_files = attempt_decryption(
            os.path.join(original_dir, args.pcap_file),
            args.key_file,
            args.keylog_file
        )
        
        # Analyze any successfully decrypted files
        for decrypted_file in decrypted_files:
            analyze_decrypted_traffic(decrypted_file)
        
        print(f"\n[*] Decryption attempts complete")
        if decrypted_files:
            print(f"[+] Decrypted files saved to {output_dir.absolute()}/")
            print("[+] Next steps:")
            print("    1. Analyze decrypted HTTP traffic for sensitive data")
            print("    2. Look for authentication credentials")
            print("    3. Check for command-and-control communications")
        else:
            print("[-] No traffic decrypted. Possible reasons:")
            print("    - No decryption keys provided")
            print("    - Keys don't match the encrypted sessions")
            print("    - Traffic uses perfect forward secrecy (PFS)")
            print("    - Encryption is not TLS/SSL (could be SSH, custom crypto)")
        
    finally:
        os.chdir(original_dir)
    
    return 0

if __name__ == "__main__":
    main()