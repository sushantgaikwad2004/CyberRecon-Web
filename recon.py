import requests
import socket
import whois
import dns.resolver

def basic_info(domain):
    try:
        ip = socket.gethostbyname(domain)
        res = requests.get(f"http://{domain}", timeout=5)
        loc = requests.get(f"http://ip-api.com/json/{ip}").json()

        return {
            "ip": ip,
            "status": res.status_code,
            "country": loc.get("country"),
            "city": loc.get("city"),
            "isp": loc.get("isp")
        }
    except:
        return None


def whois_lookup(domain):
    try:
        info = whois.whois(domain)
        return {
            "registrar": info.registrar,
            "creation": str(info.creation_date),
            "expiry": str(info.expiration_date),
            "nameservers": info.name_servers
        }
    except:
        return None


def dns_records(domain):
    records = {}
    for record in ["A", "NS", "MX"]:
        try:
            result = dns.resolver.resolve(domain, record)
            records[record] = [r.to_text() for r in result]
        except:
            records[record] = []
    return records


def subdomain_scan(domain):
    found = []
    with open("subdomains.txt") as f:
        subs = f.read().splitlines()

    for sub in subs:
        subdomain = f"{sub}.{domain}"
        try:
            ip = socket.gethostbyname(subdomain)
            found.append(f"{subdomain} → {ip}")
        except:
            pass
    return found


def port_scan(domain):
    open_ports = []
    common_ports = [21, 22, 25, 53, 80, 110, 443, 3306]

    for port in common_ports:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(1)

        try:
            result = sock.connect_ex((domain, port))
            if result == 0:
                open_ports.append(port)
        except:
            pass
        sock.close()

    return open_ports
