"""
局域网活跃设备扫描器
扫描与你同一子网下有多少设备在线（共享同一出口IP）

使用方法：
    pip install scapy
    sudo python lan_scanner.py

注意：需要 root/管理员权限才能发送 ARP 包
"""

import subprocess
import platform
import socket
import ipaddress
import re
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed


def get_local_ip():
    """获取本机局域网 IP 地址"""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
    finally:
        s.close()
    return ip


def get_subnet(ip, prefix=24):
    """根据本机 IP 计算子网范围（默认 /24）"""
    network = ipaddress.IPv4Network(f"{ip}/{prefix}", strict=False)
    return network


def ping_host(ip):
    """Ping 单个主机，判断是否在线"""
    ip_str = str(ip)
    param = "-n" if platform.system().lower() == "windows" else "-c"
    timeout_param = "-w" if platform.system().lower() == "windows" else "-W"
    try:
        result = subprocess.run(
            ["ping", param, "1", timeout_param, "1", ip_str],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=3
        )
        return ip_str if result.returncode == 0 else None
    except (subprocess.TimeoutExpired, Exception):
        return None


def scan_with_ping(subnet):
    """使用多线程 Ping 扫描子网"""
    print(f"\n📡 正在扫描子网: {subnet}")
    print(f"   共 {subnet.num_addresses} 个地址，请稍候...\n")

    alive_hosts = []
    total = subnet.num_addresses - 2  # 去掉网络地址和广播地址
    done = 0

    with ThreadPoolExecutor(max_workers=100) as executor:
        futures = {
            executor.submit(ping_host, ip): ip
            for ip in subnet.hosts()
        }
        for future in as_completed(futures):
            done += 1
            result = future.result()
            if result:
                alive_hosts.append(result)
            # 进度显示
            print(f"\r   进度: {done}/{total}  已发现: {len(alive_hosts)} 台设备", end="", flush=True)

    print()  # 换行
    return sorted(alive_hosts, key=lambda x: ipaddress.IPv4Address(x))


def try_scapy_scan(subnet_str):
    """尝试使用 scapy 进行更精准的 ARP 扫描"""
    try:
        from scapy.all import ARP, Ether, srp
        print(f"\n📡 使用 ARP 扫描子网: {subnet_str}")
        print("   ARP 扫描更准确，请稍候...\n")

        arp = ARP(pdst=str(subnet_str))
        ether = Ether(dst="ff:ff:ff:ff:ff:ff")
        packet = ether / arp

        result = srp(packet, timeout=3, verbose=0)[0]
        alive = []
        for sent, received in result:
            alive.append({
                "ip": received.psrc,
                "mac": received.hwsrc
            })
        return alive
    except ImportError:
        return None
    except PermissionError:
        print("   ⚠️  ARP 扫描需要 root 权限，回退到 Ping 扫描...")
        return None


def get_public_ip():
    """获取公网出口 IP"""
    try:
        import urllib.request
        response = urllib.request.urlopen("https://api.ipify.org", timeout=5)
        return response.read().decode("utf-8")
    except Exception:
        return "无法获取"


def main():
    print("=" * 55)
    print("       🔍 局域网设备扫描器")
    print("       查看同一网络下有多少设备在线")
    print("=" * 55)

    local_ip = get_local_ip()
    public_ip = get_public_ip()
    subnet = get_subnet(local_ip)

    print(f"\n   本机内网 IP:  {local_ip}")
    print(f"   公网出口 IP:  {public_ip}")
    print(f"   扫描子网:     {subnet}")

    # 优先尝试 ARP 扫描
    scapy_result = try_scapy_scan(subnet)

    if scapy_result is not None:
        # ARP 扫描成功
        print(f"\n{'='*55}")
        print(f"   ✅ 扫描完成！发现 {len(scapy_result)} 台在线设备")
        print(f"{'='*55}\n")
        print(f"   {'序号':<6}{'IP 地址':<18}{'MAC 地址'}")
        print(f"   {'-'*50}")
        for i, host in enumerate(scapy_result, 1):
            marker = " ← 本机" if host["ip"] == local_ip else ""
            print(f"   {i:<6}{host['ip']:<18}{host['mac']}{marker}")
    else:
        # 回退到 Ping 扫描
        alive_hosts = scan_with_ping(subnet)
        print(f"\n{'='*55}")
        print(f"   ✅ 扫描完成！发现 {len(alive_hosts)} 台在线设备")
        print(f"{'='*55}\n")
        print(f"   {'序号':<6}{'IP 地址'}")
        print(f"   {'-'*30}")
        for i, ip in enumerate(alive_hosts, 1):
            marker = " ← 本机" if ip == local_ip else ""
            print(f"   {i:<6}{ip}{marker}")

    print(f"\n💡 提示:")
    print(f"   - 以上设备共享公网 IP: {public_ip}")
    print(f"   - 实际共享该出口 IP 的设备可能更多（其他子网）")
    print(f"   - 安装 scapy (pip install scapy) 并用 sudo 运行可获取 MAC 地址")
    print()


if __name__ == "__main__":
    main()