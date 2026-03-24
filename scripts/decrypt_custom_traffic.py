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
import os
from pathlib import Path
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import padding
from cryptography.hazmat.backends import default_backend
import base64
import hashlib

def derive_key(key_str, key_size):
    """根据字符串派生指定长度的密钥"""
    if isinstance(key_str, str):
        key_bytes = key_str.encode('utf-8', errors='ignore')
    else:
        key_bytes = key_str
    
    if len(key_bytes) >= key_size:
        return key_bytes[:key_size]
    
    # 使用SHA256扩展密钥
    hash_obj = hashlib.sha256(key_bytes)
    return hash_obj.digest()[:key_size]

def decrypt_aes(ciphertext, key, iv=None, mode='cbc'):
    """解密AES加密数据"""
    try:
        # 派生密钥（AES-128/192/256）
        key_len = len(key)
        if key_len <= 16:
            key_size = 16  # AES-128
        elif key_len <= 24:
            key_size = 24  # AES-192
        else:
            key_size = 32  # AES-256
            
        key_bytes = derive_key(key, key_size)
        
        # 处理IV
        if iv:
            iv_bytes = iv.encode('utf-8') if isinstance(iv, str) else iv
        else:
            # 如果没有提供IV，使用全零IV（不推荐但常见）
            iv_bytes = b'\x00' * 16
        
        # 选择加密模式
        if mode.lower() == 'cbc':
            cipher = Cipher(algorithms.AES(key_bytes), modes.CBC(iv_bytes), backend=default_backend())
        elif mode.lower() == 'ecb':
            cipher = Cipher(algorithms.AES(key_bytes), modes.ECB(), backend=default_backend())
        elif mode.lower() == 'ctr':
            cipher = Cipher(algorithms.AES(key_bytes), modes.CTR(iv_bytes), backend=default_backend())
        elif mode.lower() == 'gcm':
            # GCM模式需要额外的auth_tag，这里简化处理
            cipher = Cipher(algorithms.AES(key_bytes), modes.GCM(iv_bytes), backend=default_backend())
        else:
            raise ValueError(f"不支持的AES模式: {mode}")
        
        decryptor = cipher.decryptor()
        
        # 解密
        decrypted = decryptor.update(ciphertext) + decryptor.finalize()
        
        # 尝试去除PKCS7填充（仅CBC/ECB模式）
        if mode.lower() in ['cbc', 'ecb']:
            try:
                unpadder = padding.PKCS7(128).unpadder()
                decrypted = unpadder.update(decrypted) + unpadder.finalize()
            except:
                # 填充错误，可能不是PKCS7填充
                pass
        
        return decrypted
    except Exception as e:
        raise ValueError(f"AES解密失败: {e}")

def decrypt_rc4(ciphertext, key):
    """解密RC4加密数据"""
    try:
        # RC4密钥通常为1-256字节
        key_bytes = derive_key(key, 16)  # 常用16字节
        algorithm = algorithms.ARC4(key_bytes)
        cipher = Cipher(algorithm, mode=None, backend=default_backend())
        decryptor = cipher.decryptor()
        return decryptor.update(ciphertext) + decryptor.finalize()
    except Exception as e:
        raise ValueError(f"RC4解密失败: {e}")

def decrypt_xor(ciphertext, key):
    """解密XOR加密数据"""
    try:
        if isinstance(key, str):
            key_bytes = key.encode('utf-8', errors='ignore')
        else:
            key_bytes = key
            
        if len(key_bytes) == 0:
            raise ValueError("XOR密钥不能为空")
            
        result = bytearray()
        for i in range(len(ciphertext)):
            result.append(ciphertext[i] ^ key_bytes[i % len(key_bytes)])
        return bytes(result)
    except Exception as e:
        raise ValueError(f"XOR解密失败: {e}")

def decrypt_des(ciphertext, key, iv=None, mode='cbc'):
    """解密DES加密数据"""
    try:
        # DES密钥为8字节
        key_bytes = derive_key(key, 8)
        
        if iv:
            iv_bytes = iv.encode('utf-8') if isinstance(iv, str) else iv
        else:
            iv_bytes = b'\x00' * 8
        
        if mode.lower() == 'cbc':
            cipher = Cipher(algorithms.TripleDES(key_bytes), modes.CBC(iv_bytes), backend=default_backend())
        elif mode.lower() == 'ecb':
            cipher = Cipher(algorithms.TripleDES(key_bytes), modes.ECB(), backend=default_backend())
        else:
            raise ValueError(f"不支持的DES模式: {mode}")
        
        decryptor = cipher.decryptor()
        decrypted = decryptor.update(ciphertext) + decryptor.finalize()
        
        # 尝试去除填充
        if mode.lower() == 'cbc':
            try:
                unpadder = padding.PKCS7(64).unpadder()
                decrypted = unpadder.update(decrypted) + unpadder.finalize()
            except:
                pass
        
        return decrypted
    except Exception as e:
        raise ValueError(f"DES解密失败: {e}")

def decrypt_base64(data):
    """解密Base64编码数据（多层Base64常见于webshell）"""
    decoded = data
    max_layers = 5  # 防止无限循环
    
    for i in range(max_layers):
        try:
            # 尝试解码
            if isinstance(decoded, str):
                temp = base64.b64decode(decoded, validate=True)
            else:
                temp = base64.b64decode(decoded.decode('utf-8', errors='ignore'), validate=True)
            
            # 检查解码后是否为可打印文本
            try:
                temp_str = temp.decode('utf-8', errors='ignore')
                if all(32 <= ord(c) <= 126 for c in temp_str[:100] if temp_str):
                    decoded = temp
                else:
                    break
            except:
                decoded = temp
                
        except (base64.binascii.Error, UnicodeDecodeError):
            break
    
    return decoded

def analyze_decrypted_content(decrypted_data, output_file):
    """分析解密后的内容，识别后门特征"""
    try:
        # 尝试解码为文本
        text = decrypted_data.decode('utf-8', errors='ignore')
        
        # 常见后门命令特征
        backdoor_patterns = [
            ('命令执行', ['cmd=', 'exec=', 'system(', 'shell_exec', 'popen(']),
            ('文件操作', ['readfile', 'writefile', 'fopen', 'fwrite', 'upload']),
            ('代码执行', ['eval(', 'assert(', 'create_function', '$_(GET|POST)']),
            ('数据库操作', ['mysql_', 'mysqli_', 'sql=', 'select ', 'insert ']),
            ('信息收集', ['phpinfo', 'uname', 'whoami', 'dir ', 'ls ']),
        ]
        
        findings = []
        for category, patterns in backdoor_patterns:
            for pattern in patterns:
                if pattern.lower() in text.lower():
                    findings.append(f"{category}: 包含 '{pattern}'")
        
        # 保存分析结果
        if findings:
            analysis_file = str(output_file) + '.analysis.txt'
            with open(analysis_file, 'w', encoding='utf-8') as f:
                f.write(f"=== 后门特征分析 ===\n")
                f.write(f"文件: {output_file.name}\n")
                f.write(f"大小: {len(decrypted_data)} 字节\n\n")
                f.write("发现的嫌疑特征:\n")
                for finding in findings:
                    f.write(f"- {finding}\n")
                
                f.write(f"\n内容预览 (前500字符):\n")
                f.write(text[:500])
            
            return findings
        
    except Exception as e:
        pass
    
    return []

def decrypt_custom(pcap_file, algorithm, key, iv=None, mode=None, output_dir="decrypted_custom"):
    """主解密函数"""
    output_dir = Path(output_dir)
    output_dir.mkdir(exist_ok=True)
    
    print(f"[*] 开始解密 {pcap_file}")
    print(f"[*] 算法: {algorithm}, 密钥: {key[:10]}..., IV: {iv}, 模式: {mode or '默认'}")
    
    # 提取TCP载荷（假设加密数据在TCP负载中）
    import subprocess
    
    # 先尝试提取HTTP POST数据（常见于webshell）
    print("[+] 提取HTTP POST数据...")
    cmd = f"tshark -r {pcap_file} -Y 'http.request.method == POST' -T fields -e http.file_data 2>/dev/null"
    result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
    
    decrypted_count = 0
    all_decrypted = []
    
    # 处理HTTP POST数据
    for i, data in enumerate(result.stdout.strip().split('\n')):
        if not data or len(data) < 10:
            continue
        
        try:
            # 尝试Base64解码（webshell常用）
            if '=' in data or len(data) % 4 == 0:
                try:
                    ciphertext = base64.b64decode(data)
                except:
                    ciphertext = data.encode('utf-8')
            else:
                ciphertext = data.encode('utf-8')
            
            # 根据算法选择解密函数
            if algorithm.lower() == 'aes':
                decrypted = decrypt_aes(ciphertext, key, iv, mode or 'cbc')
            elif algorithm.lower() == 'rc4':
                decrypted = decrypt_rc4(ciphertext, key)
            elif algorithm.lower() == 'xor':
                decrypted = decrypt_xor(ciphertext, key)
            elif algorithm.lower() == 'des':
                decrypted = decrypt_des(ciphertext, key, iv, mode or 'cbc')
            elif algorithm.lower() == 'base64':
                decrypted = decrypt_base64(ciphertext)
            else:
                print(f"[-] 不支持的算法: {algorithm}")
                return
            
            # 保存解密结果
            output_file = output_dir / f"post_decrypted_{i:04d}.bin"
            with open(output_file, 'wb') as f:
                f.write(decrypted)
            
            # 分析内容
            findings = analyze_decrypted_content(decrypted, output_file)
            
            if findings:
                print(f"[!] 发现后门特征 #{i}: {len(findings)} 个特征")
                for finding in findings[:3]:  # 显示前3个
                    print(f"    - {finding}")
            else:
                # 尝试解码为文本显示
                try:
                    text = decrypted.decode('utf-8', errors='ignore')
                    if len(text) > 20:
                        print(f"[+] 解密成功 POST#{i}: {len(decrypted)} 字节，预览: {text[:80]}...")
                    else:
                        print(f"[+] 解密成功 POST#{i}: {len(decrypted)} 字节（二进制）")
                except:
                    print(f"[+] 解密成功 POST#{i}: {len(decrypted)} 字节（二进制）")
            
            decrypted_count += 1
            all_decrypted.append(decrypted)
            
        except Exception as e:
            print(f"[-] POST数据解密失败 #{i}: {e}")
            continue
    
    # 提取所有TCP载荷进行解密
    print("[+] 提取TCP载荷数据...")
    cmd = f"tshark -r {pcap_file} -Y 'tcp.payload' -T fields -e tcp.payload 2>/dev/null"
    result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
    
    for i, hex_str in enumerate(result.stdout.strip().split('\n'), start=len(all_decrypted)):
        if not hex_str or len(hex_str) < 16:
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
                decrypted = decrypt_des(ciphertext, key, iv, mode or 'cbc')
            elif algorithm.lower() == 'base64':
                decrypted = decrypt_base64(ciphertext)
            else:
                break
            
            # 保存解密结果
            output_file = output_dir / f"tcp_decrypted_{i:04d}.bin"
            with open(output_file, 'wb') as f:
                f.write(decrypted)
            
            # 分析内容
            findings = analyze_decrypted_content(decrypted, output_file)
            
            if findings:
                print(f"[!] 发现后门特征 TCP#{i}: {len(findings)} 个特征")
            else:
                # 尝试解码为文本
                try:
                    text = decrypted.decode('utf-8', errors='ignore')
                    if len(text) > 10:
                        txt_file = output_dir / f"tcp_decrypted_{i:04d}.txt"
                        with open(txt_file, 'w', encoding='utf-8') as f:
                            f.write(text)
                except:
                    pass
            
            decrypted_count += 1
            all_decrypted.append(decrypted)
            
        except Exception as e:
            # 忽略解密错误，继续尝试
            continue
    
    # 生成摘要报告
    if all_decrypted:
        report_file = output_dir / "decryption_report.txt"
        with open(report_file, 'w', encoding='utf-8') as f:
            f.write(f"=== 自定义加密流量解密报告 ===\n")
            f.write(f"PCAP文件: {pcap_file}\n")
            f.write(f"算法: {algorithm}, 密钥: {key}\n")
            f.write(f"IV: {iv}, 模式: {mode}\n")
            f.write(f"解密成功: {decrypted_count} 个载荷\n")
            f.write(f"输出目录: {output_dir.absolute()}\n\n")
            
            f.write("分析结果:\n")
            for i, decrypted in enumerate(all_decrypted[:10]):  # 只记录前10个
                try:
                    text = decrypted.decode('utf-8', errors='ignore')
                    if len(text) > 20:
                        f.write(f"{i:04d}. {len(decrypted)} 字节: {text[:100]}...\n")
                    else:
                        f.write(f"{i:04d}. {len(decrypted)} 字节 (二进制数据)\n")
                except:
                    f.write(f"{i:04d}. {len(decrypted)} 字节 (二进制数据)\n")
    
    print(f"\n[*] 解密完成，成功 {decrypted_count} 个载荷")
    print(f"[*] 输出目录: {output_dir.absolute()}")
    print(f"[*] 报告文件: {report_file if 'report_file' in locals() else 'N/A'}")

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="解密后门程序自定义加密流量")
    parser.add_argument("pcap_file", help="PCAP文件路径")
    parser.add_argument("--algorithm", "-a", required=True, 
                       choices=['aes', 'rc4', 'xor', 'des', 'base64'],
                       help="加密算法: aes, rc4, xor, des, base64")
    parser.add_argument("--key", "-k", required=True, help="加密密钥（字符串）")
    parser.add_argument("--iv", help="初始化向量（CBC/CTR模式需要）")
    parser.add_argument("--mode", "-m", default="cbc", 
                       choices=['cbc', 'ecb', 'ctr', 'gcm'],
                       help="加密模式: cbc, ecb, ctr, gcm (默认: cbc)")
    parser.add_argument("--output-dir", "-o", default="decrypted_custom",
                       help="输出目录")
    
    args = parser.parse_args()
    
    if not Path(args.pcap_file).exists():
        print(f"错误: PCAP文件 '{args.pcap_file}' 不存在")
        sys.exit(1)
    
    # 验证密钥长度
    if args.algorithm == 'aes' and len(args.key) < 8:
        print(f"警告: AES密钥过短 ({len(args.key)} 字符)，建议至少16字符")
    elif args.algorithm == 'des' and len(args.key) < 8:
        print(f"警告: DES密钥过短 ({len(args.key)} 字符)，需要至少8字符")
    
    try:
        decrypt_custom(args.pcap_file, args.algorithm, args.key, 
                       args.iv, args.mode, args.output_dir)
    except KeyboardInterrupt:
        print("\n[!] 用户中断解密")
        sys.exit(1)
    except Exception as e:
        print(f"[-] 解密过程出错: {e}")
        sys.exit(1)