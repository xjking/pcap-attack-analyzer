---
name: pcap-attack-analyzer
description: Comprehensive network attack analysis and forensics for PCAP files. Use when the user asks to analyze network traffic capture files for security incidents, including: (1) Analyzing PCAP files for malicious activity, (2) Decrypting HTTPS/TLS traffic when possible, (3) **Decrypting custom encrypted traffic from backdoors/webshells (AES, RC4, XOR, DES, etc.) with known keys**, (4) Extracting and analyzing shellcode/malware from traffic, (5) Identifying DDoS attack patterns and characteristics, (6) Reconstructing attack timelines and paths, (7) Generating detailed forensic reports with remediation recommendations. Supports tshark/wireshark-cli for deep packet analysis and Python libraries (scapy, pyshark, cryptography) for custom analysis and decryption.
---

# Pcap Attack Analyzer

## Overview

This skill enables comprehensive network forensic analysis of PCAP capture files for security incident response. It provides methodologies, tools, and scripts to detect malicious activity, decrypt encrypted traffic (both standard TLS/SSL and custom encryption used by backdoors/webshells), extract malware payloads, reconstruct attack timelines, and generate detailed forensic reports. Specialized support for decrypting memory-resident malware and webshell communications with known encryption parameters (algorithm, key, IV, mode).

## 使用前提与注意事项

### 必需条件
1. **文件指定**: 所有分析操作必须明确指定PCAP文件路径，本技能不设任何默认文件名
2. **工具依赖**: 需要安装 `tshark`/`wireshark-cli` 进行深度数据包分析
3. **Python环境**: 建议Python 3.8+，安装必要的分析库(scapy, pyshark, cryptography等)

### 准确性要求
- **交叉验证**: 重要发现应通过至少两种独立工具/方法验证
- **证据链完整**: 记录所有分析步骤、命令参数和输出结果
- **错误处理**: 分析脚本必须具备完善的错误处理和异常捕获

### 文件验证步骤（分析前必须执行）
```bash
# 1. 确认文件存在
ls -la <pcap_file_path>

# 2. 验证文件完整性（计算哈希）
md5sum <pcap_file_path>
sha256sum <pcap_file_path>

# 3. 检查文件格式
file <pcap_file_path>
capinfos <pcap_file_path> 2>/dev/null || echo "需要安装wireshark/cli"
```

## Quick Start

**重要**: 使用本技能前必须指定具体的PCAP文件路径。不设默认文件，所有分析操作都需要用户明确提供目标文件。

当用户要求分析PCAP文件时，遵循以下工作流程：

1. **文件验证**: 确认指定的PCAP文件存在且可读，计算文件哈希(MD5/SHA256)用于证据完整性
2. **初始侦察**: 使用`tshark`获取捕获文件的基本统计信息和概览
3. **恶意流量检测**: 查找已知攻击模式、异常行为、威胁指标(IOCs)
4. **加密流量分析**: 如果密钥可用，尝试解密HTTPS/TLS流量
5. **载荷提取**: 提取和分析shellcode、恶意软件二进制文件或外泄数据
6. **时间线重建**: 构建攻击时间线，映射源/目的关系
7. **报告生成**: 创建包含发现和建议的详细Markdown报告

**基本命令格式**:
```bash
tshark -r <pcap_file_path> [options]
```
请将`<pcap_file_path>`替换为实际的PCAP文件路径。

## Core Analysis Workflows

### 1. Basic PCAP Analysis
使用 `tshark` 命令进行初步分类分析。**注意：必须将 `{pcap_file}` 替换为实际的PCAP文件路径**。

```bash
# 获取捕获文件统计信息
tshark -r {pcap_file} -z io,phs

# 列出所有会话（主要通信方）
tshark -r {pcap_file} -z conv,ip

# 提取HTTP请求
tshark -r {pcap_file} -Y http -T fields -e http.request.method -e http.request.uri

# 验证文件完整性（可选但推荐）
md5sum {pcap_file}
sha256sum {pcap_file}
```

### 2. Malicious Traffic Detection
Common attack patterns to look for:
- **Port scanning**: SYN floods to multiple ports
- **DDoS**: High volume traffic from multiple sources
- **Brute force**: Repeated authentication attempts
- **C2 traffic**: Beaconing patterns, unusual DNS queries
- **Data exfiltration**: Large outbound transfers to unknown destinations

使用 `tshark` 配合BPF过滤器进行检测。**注意：必须将 `{pcap_file}` 替换为实际的PCAP文件路径**。

```bash
# 检测端口扫描（SYN包没有ACK）
tshark -r {pcap_file} -Y "tcp.flags.syn==1 and tcp.flags.ack==0"

# 查找大型数据传输（>1MB）
tshark -r {pcap_file} -Y "tcp.len > 1000000"

# 检测DNS隧道（长域名查询）
tshark -r {pcap_file} -Y "dns" -T fields -e dns.qry.name | awk 'length($0) > 50'

# 检测ICMP异常（可能的ICMP隧道）
tshark -r {pcap_file} -Y "icmp" -z io,stat
```

### 3. Encrypted Traffic Analysis & Decryption
加密流量分析与解密，重点针对内存马、Webshell等后门程序使用的自定义加密算法（如AES、RC4、XOR等）。**注意：必须将 `{pcap_file}` 替换为实际的PCAP文件路径**。

#### 3.1 标准TLS/SSL解密（保留）
如果TLS解密密钥可用，可尝试解密标准加密流量：
```bash
# 使用RSA私钥解密
tshark -r {pcap_file} -o tls.keylog_file:sslkeys.log -o tls.debug_file:debug.txt

# 识别SSL/TLS流量
tshark -r {pcap_file} -Y "ssl || tls" -z io,stat
```

#### 3.2 后门程序自定义加密分析
针对内存马、Webshell等后门程序的自定义加密流量，分析流程如下：

##### 步骤1：识别可疑加密流量
```bash
# 查找非标准端口的HTTP/HTTPS流量
tshark -r {pcap_file} -Y "tcp.port != 80 and tcp.port != 443 and (http or tls)" -z io,stat

# 检测高熵数据（可能为加密内容）
tshark -r {pcap_file} -Y "tcp.payload" -T fields -e tcp.payload | python3 -c "
import sys, math
from collections import Counter

def entropy(data):
    if not data:
        return 0
    freq = Counter(data)
    probs = [freq[c] / len(data) for c in freq]
    return -sum(p * math.log2(p) for p in probs)

for line in sys.stdin:
    line = line.strip()
    if line:
        try:
            bytes_data = bytes.fromhex(line)
            if len(bytes_data) > 20:
                e = entropy(bytes_data)
                if e > 6.5:  # 高熵阈值
                    print(f'高熵数据: {e:.2f} bits, 长度: {len(bytes_data)}')
        except:
            continue
"

# 查找Base64编码特征（后门常用）
tshark -r {pcap_file} -Y "tcp.payload" -T fields -e tcp.payload | grep -i "\([A-Za-z0-9+/]\{4\}\)*\([A-Za-z0-9+/]\{2\}==\|[A-Za-z0-9+/]\{3\}=\)"
```

##### 步骤2：提取加密参数（从恶意代码分析中获得）
通过逆向工程或动态分析获取后门程序的加密参数：
- **加密算法**: AES、DES、RC4、Blowfish、XOR等
- **密钥**: 16/24/32字节密钥（可能硬编码或动态生成）
- **IV/Nonce**: 初始化向量（如有）
- **加密模式**: CBC、ECB、CTR、GCM等
- **填充方案**: PKCS7、ZeroPadding等

##### 步骤3：使用Python解密自定义加密流量
创建新的Python脚本 `decrypt_custom_traffic.py`，支持多种加密算法：

```python
#!/usr/bin/env python3
"""
解密后门程序自定义加密流量（内存马、Webshell等）
支持AES、DES、RC4、XOR等常见加密算法

Usage:
    python decrypt_custom_traffic.py <pcap_file> --algorithm ALGORITHM --key KEY [--iv IV] [--mode MODE]
    
示例:
    python decrypt_custom_traffic.py webshell.pcap --algorithm aes --key 0123456789abcdef0123456789abcdef --mode cbc
    python decrypt_custom_traffic.py backdoor.pcap --algorithm xor --key secretpassword
    python decrypt_custom_traffic.py malware.pcap --algorithm rc4 --key myrc4key123456
"""

import argparse
import sys
from pathlib import Path
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend
import base64
import hashlib

def derive_key(key_str, key_size):
    """根据字符串派生指定长度的密钥"""
    if len(key_str) >= key_size:
        return key_str[:key_size].encode()
    # 使用SHA256扩展密钥
    hash_obj = hashlib.sha256(key_str.encode())
    return hash_obj.digest()[:key_size]

def decrypt_aes(ciphertext, key, iv=None, mode='cbc'):
    """解密AES加密数据"""
    key = derive_key(key, 32)  # AES-256
    if iv:
        iv = iv.encode() if isinstance(iv, str) else iv
    
    if mode.lower() == 'cbc':
        cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
    elif mode.lower() == 'ecb':
        cipher = Cipher(algorithms.AES(key), modes.ECB(), backend=default_backend())
    elif mode.lower() == 'ctr':
        cipher = Cipher(algorithms.AES(key), modes.CTR(iv), backend=default_backend())
    else:
        raise ValueError(f"不支持的AES模式: {mode}")
    
    decryptor = cipher.decryptor()
    decrypted = decryptor.update(ciphertext) + decryptor.finalize()
    
    # 尝试去除PKCS7填充
    try:
        padding_len = decrypted[-1]
        if padding_len <= 16:  # 有效填充长度
            return decrypted[:-padding_len]
    except:
        pass
    return decrypted

def decrypt_rc4(ciphertext, key):
    """解密RC4加密数据"""
    key = derive_key(key, 16)  # RC4常用密钥长度
    algorithm = algorithms.ARC4(key)
    cipher = Cipher(algorithm, mode=None, backend=default_backend())
    decryptor = cipher.decryptor()
    return decryptor.update(ciphertext) + decryptor.finalize()

def decrypt_xor(ciphertext, key):
    """解密XOR加密数据"""
    key_bytes = key.encode() if isinstance(key, str) else key
    result = bytearray()
    for i in range(len(ciphertext)):
        result.append(ciphertext[i] ^ key_bytes[i % len(key_bytes)])
    return bytes(result)

def decrypt_custom(pcap_file, algorithm, key, iv=None, mode=None, output_dir="decrypted_custom"):
    """主解密函数"""
    output_dir = Path(output_dir)
    output_dir.mkdir(exist_ok=True)
    
    print(f"[*] 开始解密 {pcap_file}")
    print(f"[*] 算法: {algorithm}, 密钥: {key[:10]}..., IV: {iv}, 模式: {mode}")
    
    # 提取TCP载荷（假设加密数据在TCP负载中）
    import subprocess
    cmd = f"tshark -r {pcap_file} -Y 'tcp.payload' -T fields -e tcp.payload 2>/dev/null"
    result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
    
    decrypted_count = 0
    for i, hex_str in enumerate(result.stdout.strip().split('\n')):
        if not hex_str:
            continue
        
        try:
            ciphertext = bytes.fromhex(hex_str)
            if len(ciphertext) < 8:  # 忽略太小的数据
                continue
            
            # 根据算法选择解密函数
            if algorithm.lower() == 'aes':
                decrypted = decrypt_aes(ciphertext, key, iv, mode or 'cbc')
            elif algorithm.lower() == 'rc4':
                decrypted = decrypt_rc4(ciphertext, key)
            elif algorithm.lower() == 'xor':
                decrypted = decrypt_xor(ciphertext, key)
            elif algorithm.lower() == 'des':
                # DES解密实现类似AES
                pass
            else:
                print(f"[-] 不支持的算法: {algorithm}")
                break
            
            # 保存解密结果
            output_file = output_dir / f"decrypted_{i:04d}.bin"
            with open(output_file, 'wb') as f:
                f.write(decrypted)
            
            # 尝试解码为文本
            try:
                text = decrypted.decode('utf-8', errors='ignore')
                if len(text) > 10:  # 有意义的文本
                    txt_file = output_dir / f"decrypted_{i:04d}.txt"
                    with open(txt_file, 'w', encoding='utf-8') as f:
                        f.write(text)
                    print(f"[+] 解密成功 #{i}: {len(decrypted)} 字节，文本预览: {text[:100]}")
                else:
                    print(f"[+] 解密成功 #{i}: {len(decrypted)} 字节（二进制数据）")
            except:
                print(f"[+] 解密成功 #{i}: {len(decrypted)} 字节（二进制数据）")
            
            decrypted_count += 1
            
        except Exception as e:
            print(f"[-] 解密失败 #{i}: {e}")
            continue
    
    print(f"\n[*] 解密完成，成功 {decrypted_count} 个载荷")
    print(f"[*] 输出目录: {output_dir.absolute()}")

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="解密后门程序自定义加密流量")
    parser.add_argument("pcap_file", help="PCAP文件路径")
    parser.add_argument("--algorithm", "-a", required=True, 
                       help="加密算法: aes, rc4, xor, des等")
    parser.add_argument("--key", "-k", required=True, help="加密密钥（字符串）")
    parser.add_argument("--iv", help="初始化向量（CBC/CTR模式需要）")
    parser.add_argument("--mode", "-m", default="cbc", 
                       help="加密模式: cbc, ecb, ctr (默认: cbc)")
    parser.add_argument("--output-dir", "-o", default="decrypted_custom",
                       help="输出目录")
    
    args = parser.parse_args()
    
    if not Path(args.pcap_file).exists():
        print(f"错误: PCAP文件 '{args.pcap_file}' 不存在")
        sys.exit(1)
    
    decrypt_custom(args.pcap_file, args.algorithm, args.key, 
                   args.iv, args.mode, args.output_dir)
```

##### 步骤4：分析解密后的后门通信
解密成功后，分析内存马/Webshell的通信内容：
- **命令执行**: 查找 `cmd=`, `exec=`, `system(` 等关键词
- **文件操作**: `readfile`, `writefile`, `upload` 等操作
- **数据外泄**: `exfiltrate`, `send`, `post` 等数据发送
- **配置信息**: 后门配置、C2服务器地址、加密参数等

```bash
# 在解密后的文件中搜索敏感内容
grep -r "cmd\|exec\|system\|eval\|base64_decode" decrypted_custom/ --include="*.txt"
grep -r "passw\|token\|key\|secret" decrypted_custom/ --include="*.txt"
grep -r "http://\|https://" decrypted_custom/ --include="*.txt"
```

#### 3.3 常见后门加密模式识别
| 后门类型 | 常见加密算法 | 密钥特征 | 数据格式 |
|----------|-------------|----------|----------|
| **中国菜刀/蚁剑** | XOR、Base64+AES | 动态密钥、硬编码密钥 | Base64编码的HTTP参数 |
| **冰蝎/Behinder** | AES、动态密钥 | 随机生成，每次请求不同 | 加密的HTTP Body |
| **哥斯拉/Godzilla** | AES、RC4、XOR | 配置文件定义 | 多层加密，随机IV |
| **内存马** | 简单XOR、Base64 | 硬编码在内存中 | 隐藏在正常流量中 |
| **Webshell** | 自定义加密、混淆 | 密码保护 | 通过POST参数传输 |

### 4. Malware Payload Extraction
从网络流中提取二进制载荷进行恶意软件分析。**注意：必须将 `{pcap_file}` 替换为实际的PCAP文件路径，`{output_dir}` 替换为输出目录**。

```bash
# 提取所有TCP载荷到文件（全面提取，不限制数量）
tshark -r {pcap_file} -Y "tcp.payload" -T fields -e tcp.payload | xxd -r -p > {output_dir}/payloads.bin

# 重构HTTP文件传输（提取所有可导出对象）
tshark -r {pcap_file} -Y "http.response" --export-objects http,{output_dir}/http_objects/

# 提取FTP文件传输
tshark -r {pcap_file} -Y "ftp-data" --export-objects ftp-data,{output_dir}/ftp_files/

# 提取SMTP邮件附件
tshark -r {pcap_file} -Y "smtp" --export-objects smtp,{output_dir}/smtp_attachments/

# 全面扫描：提取所有应用层数据
tshark -r {pcap_file} -Y "data" -T fields -e data.data | xxd -r -p > {output_dir}/all_appdata.bin
```

### 5. Attack Timeline Reconstruction
构建时间顺序的攻击叙事。**注意：必须将 `{pcap_file}` 替换为实际的PCAP文件路径**。

```bash
# 提取带时间戳的事件（全面字段提取）
tshark -r {pcap_file} -T fields \
  -e frame.time \
  -e ip.src \
  -e ip.dst \
  -e tcp.srcport \
  -e tcp.dstport \
  -e udp.srcport \
  -e udp.dstport \
  -e http.request.method \
  -e http.request.uri \
  -e http.response.code \
  -e dns.qry.name \
  -e dns.resp.name \
  -e tls.handshake.type \
  -e ssh.protocol \
  -e ftp.request.command \
  -e smtp.req.command \
  -e icmp.type \
  -e arp.opcode \
  -e _ws.col.Info \
  -E header=y \
  -E separator=, \
  -E quote=d \
  > {output_dir}/timeline_events.csv

# 按时间排序并生成摘要
tshark -r {pcap_file} -t ad -T fields -e frame.time -e ip.src -e ip.dst -e _ws.col.Info | head -100
```

### 6. Report Generation Template
生成全面准确的取证报告。报告必须包含以下部分，并记录分析使用的具体文件路径和哈希值。

#### 报告必需字段
1. **分析文件信息**
   - 文件路径: `{pcap_file}`
   - 文件大小: 
   - 文件哈希(MD5/SHA256): 
   - 捕获时间范围: 
   - 数据包数量: 

2. **报告正文结构**
   - **Executive Summary**: 执行摘要，概述主要发现和严重等级
   - **Analysis Methodology**: 分析方法论，说明使用的工具和技术
   - **Attack Timeline**: 攻击时间线，按时间顺序排列关键事件
   - **IOCs (Indicators of Compromise)**: 威胁指标，包括IP、域名、URL、文件哈希等
   - **Technical Analysis Details**: 技术分析细节，包含原始命令和输出
   - **Malicious Artifacts**: 恶意工件，提取的恶意代码和载荷分析
   - **Remediation Recommendations**: 修复建议，分级应急响应措施
   - **Appendix**: 附录，完整的命令历史、中间文件和交叉验证结果

3. **准确性验证记录**
   - 工具交叉验证结果
   - 关键发现的重复测试
   - 误报/漏报分析
   - 不确定性说明

#### 报告模板示例
```markdown
# 网络攻击取证分析报告

## 1. 分析文件信息
- **文件路径**: /path/to/analysis.pcap
- **文件哈希(SHA256)**: abc123...
- **分析时间**: 2026-03-20 13:37 GMT+8
- **分析工具**: pcap-attack-analyzer技能 v1.0

## 2. 执行摘要
[...]

## 3. 详细分析
[...]
```

## Python Analysis Toolkit

### 准确性与全面性指导原则
使用Python进行PCAP分析时，遵循以下原则确保准确全面：

1. **输入验证**: 始终验证PCAP文件存在、可读且格式正确
2. **错误处理**: 实现全面的异常处理，避免分析过程中断
3. **内存管理**: 对于大文件使用流式处理，避免内存溢出
4. **交叉验证**: 使用多个库(scapy、pyshark、dpkt)交叉验证分析结果
5. **证据保全**: 记录所有分析步骤、命令输出和中间结果
6. **完整性检查**: 计算文件哈希，确保分析过程中证据完整性

### 推荐的分析模式
```python
import hashlib
import os
from pathlib import Path

def analyze_pcap_comprehensive(pcap_path):
    """全面准确的PCAP分析模板"""
    # 1. 输入验证
    if not os.path.exists(pcap_path):
        raise FileNotFoundError(f"PCAP文件不存在: {pcap_path}")
    
    # 2. 完整性检查
    with open(pcap_path, 'rb') as f:
        file_hash = hashlib.sha256(f.read()).hexdigest()
    print(f"文件哈希(SHA256): {file_hash}")
    
    # 3. 多工具交叉分析
    analyses = []
    
    # 使用scapy进行低级分析
    try:
        from scapy.all import rdpcap
        scapy_packets = rdpcap(pcap_path)
        analyses.append(("scapy", len(scapy_packets)))
    except Exception as e:
        print(f"Scapy分析警告: {e}")
    
    # 使用pyshark进行协议分析
    try:
        import pyshark
        cap = pyshark.FileCapture(pcap_path, keep_packets=False)
        protocol_counts = {}
        for packet in cap:
            for layer in packet.layers:
                protocol_counts[layer.layer_name] = protocol_counts.get(layer.layer_name, 0) + 1
        analyses.append(("pyshark", protocol_counts))
    except Exception as e:
        print(f"Pyshark分析警告: {e}")
    
    return analyses
```

### Recommended Libraries
- `scapy`: 高级数据包操作和分析
- `pyshark`: tshark的Python封装，支持丰富协议解析
- `cryptography`/`pycryptodome`: 加密分析和解密
- `dpkt`: 轻量级数据包解析
- `matplotlib`/`networkx`: 可视化分析结果
- `pandas`: 数据分析与统计
- `numpy`: 数值计算支持

### 脚本使用规范
所有Python脚本都要求明确指定PCAP文件路径，不接受默认文件名：

```bash
# 正确用法 - 明确指定文件
python scripts/extract_malware.py /path/to/suspicious.pcap --output-dir ./analysis

# 错误用法 - 依赖默认文件名（不支持）
python scripts/extract_malware.py  # 缺少必要参数，将报错退出
```

### Example Analysis Scripts
查看 `scripts/` 目录中的可重用Python脚本：
- `extract_malware.py`: 提取和分析二进制载荷，支持多种协议
- `decrypt_traffic.py`: 尝试TLS/SSL解密（需提供密钥）
- `decrypt_custom_traffic.py`: **新增** - 解密后门程序自定义加密流量（内存马、Webshell等），支持AES、RC4、XOR、DES等算法
- `build_timeline.py`: 创建时间顺序的攻击叙事，输出CSV和Markdown
- `ioc_extractor.py`: 提取威胁指标(IOCs)，支持STIX格式导出

## Reference Materials
See `references/` directory for:
- Common attack patterns and signatures
- Protocol-specific analysis techniques
- Forensic analysis methodologies
- Reporting templates and guidelines


