import nmap
import socket
import psutil
import ipaddress

def get_subnet():
    ip = ""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.connect(("8.8.8.8", 80))
        ip =  s.getsockname()[0]
    if ip == "":
        raise RuntimeError("Could not determine IP address")
    
    for _, addrs in psutil.net_if_addrs().items():
        for addr in addrs:
            if addr.family == socket.AF_INET and addr.address == ip:
                return str(ipaddress.ip_network(f"{ip}/{addr.netmask}", strict=False))

    raise RuntimeError("Could not determine subnet")

def scan(net):
    nm = nmap.PortScanner()
    nm.scan(hosts=net, arguments="-sV -T4")

    for host in nm.all_hosts():
        print(host, nm[host].state())
        for proto in nm[host].all_protocols():
            for port, info in nm[host][proto].items():
                print(f"  {port}/{proto}  {info['state']}  {info['name']}  {info.get('version', '')}")

if __name__ == "__main__":
    net = get_subnet()
    scan(net)