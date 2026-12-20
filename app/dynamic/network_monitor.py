"""Dynamic network analysis: pcap capture parsing (DNS / HTTP / TLS-SNI) + per-app socket sampling."""
import ipaddress
import math
import socket
import struct
from collections import Counter, defaultdict
from pathlib import Path

from . import adb
from .common import indicator

GUEST_IP = "10.0.2.15"
EMU_NET = ipaddress.ip_network("10.0.2.0/24")
NOISE_SUFFIXES = ("google.com", "googleapis.com", "gstatic.com", "gvt1.com", "gvt2.com", "android.com",
                  "ggpht.com", "googleusercontent.com", "ntp.org", "1e100.net", "googlezip.net")
SUSPICIOUS_DOMAINS = {
    "api.telegram.org": "Telegram Bot API (common C2 / exfiltration channel)",
    "discord.com": "Discord (webhook exfiltration)", "discordapp.com": "Discord (webhook exfiltration)",
    "pastebin.com": "Paste site (payload / config hosting)", "transfer.sh": "Anonymous file hosting",
    "ngrok.io": "Tunnelling service", "ngrok-free.app": "Tunnelling service",
    "duckdns.org": "Dynamic DNS", "no-ip.com": "Dynamic DNS", "no-ip.org": "Dynamic DNS",
    "000webhostapp.com": "Free hosting often used for phishing / C2",
}
SUSPICIOUS_PORTS = {6667: "IRC", 6697: "IRC (TLS)", 9001: "Tor relay", 9050: "Tor SOCKS",
                    4444: "Metasploit default", 1337: "Common backdoor port", 31337: "Backdoor port"}
HTTP_METHODS = (b"GET ", b"POST ", b"PUT ", b"HEAD ", b"DELETE ", b"OPTIONS ", b"PATCH ")


def _is_noise(domain: str) -> bool:
    return domain == "localhost" or any(domain == s or domain.endswith("." + s) for s in NOISE_SUFFIXES)


def _entropy(text: str) -> float:
    counts = Counter(text)
    return -sum(c / len(text) * math.log2(c / len(text)) for c in counts.values()) if text else 0.0


def _looks_generated(domain: str) -> bool:
    parts = domain.split(".")
    label = parts[-2] if len(parts) >= 2 else parts[0]
    return len(label) >= 10 and _entropy(label) > 3.4 and not any(w in label for w in ("google", "android"))


def _sni(payload: bytes) -> str | None:
    """Pull the server name out of a TLS ClientHello."""
    try:
        if len(payload) < 43 or payload[0] != 0x16 or payload[5] != 0x01:
            return None
        pos = 43
        pos += 1 + payload[pos]
        pos += 2 + int.from_bytes(payload[pos:pos + 2], "big")
        pos += 1 + payload[pos]
        end = pos + 2 + int.from_bytes(payload[pos:pos + 2], "big")
        pos += 2
        while pos + 4 <= end:
            ext_type = int.from_bytes(payload[pos:pos + 2], "big")
            ext_len = int.from_bytes(payload[pos + 2:pos + 4], "big")
            pos += 4
            if ext_type == 0:
                name_len = int.from_bytes(payload[pos + 3:pos + 5], "big")
                return payload[pos + 5:pos + 5 + name_len].decode("ascii", "ignore").lower()
            pos += ext_len
    except (IndexError, ValueError):
        return None
    return None


class ConnectionSampler:
    """Reads /proc/net/* and keeps only sockets owned by the app's UID (accurate attribution)."""
    FILES = {"tcp": "/proc/net/tcp", "tcp6": "/proc/net/tcp6", "udp": "/proc/net/udp", "udp6": "/proc/net/udp6"}

    def __init__(self, uid: int):
        self.uid = uid
        self.seen: dict[tuple, dict] = {}

    @staticmethod
    def _addr(text: str):
        host, port = text.split(":")
        if len(host) == 8:
            ip = socket.inet_ntoa(struct.pack("<I", int(host, 16)))
        else:
            raw = b"".join(struct.pack("<I", int(host[i:i + 8], 16)) for i in range(0, 32, 8))
            v6 = ipaddress.IPv6Address(raw)
            ip = str(v6.ipv4_mapped or v6)
        return ip, int(port, 16)

    def sample(self, t: float) -> list[dict]:
        fresh = []
        for proto, path in self.FILES.items():
            for line in adb.shell(f"cat {path}").splitlines()[1:]:
                f = line.split()
                if len(f) < 8 or not f[7].isdigit() or int(f[7]) != self.uid:
                    continue
                try:
                    ip, port = self._addr(f[2])
                    addr = ipaddress.ip_address(ip)
                except ValueError:
                    continue
                if port == 0 or addr.is_loopback or addr.is_unspecified or (addr.version == 4 and addr in EMU_NET):
                    continue
                key = (proto[:3], ip, port)
                if key not in self.seen:
                    self.seen[key] = {"proto": proto[:3].upper(), "ip": ip, "port": port, "first_seen": round(t, 1)}
                    fresh.append(self.seen[key])
        return fresh


def analyze_traffic(pcap: Path | None, since: float, sampler: ConnectionSampler | None) -> dict:
    dns = defaultdict(lambda: {"count": 0})
    ip_to_domain: dict[str, str] = {}
    http, sni_hits = [], Counter()
    tx = rx = packets = 0
    note = ""

    if pcap and Path(pcap).exists() and Path(pcap).stat().st_size > 24:
        try:
            from scapy.all import DNS, IP, TCP, UDP, PcapReader, Raw
        except ImportError:
            note = "scapy not installed: pcap not parsed."
        else:
            try:
                with PcapReader(str(pcap)) as reader:
                    for pkt in reader:
                        if IP not in pkt or float(pkt.time) < since:
                            continue
                        ip, packets = pkt[IP], packets + 1
                        size = len(pkt)
                        if ip.src == GUEST_IP:
                            tx += size
                        else:
                            rx += size
                        if UDP in pkt and pkt.haslayer(DNS):
                            d = pkt[DNS]
                            if d.qd is None:
                                continue
                            qname = d.qd.qname.decode(errors="ignore").rstrip(".").lower()
                            if d.qr == 0:
                                dns[qname]["count"] += 1
                            else:
                                for i in range(d.ancount or 0):
                                    rr = d.an[i]
                                    if getattr(rr, "type", 0) == 1:
                                        ip_to_domain[str(rr.rdata)] = qname
                            continue
                        if ip.src != GUEST_IP or ipaddress.ip_address(ip.dst) in EMU_NET or TCP not in pkt:
                            continue
                        payload = bytes(pkt[TCP].payload) if Raw in pkt else b""
                        if payload.startswith(HTTP_METHODS) and len(http) < 200:
                            head = payload.split(b"\r\n\r\n", 1)[0].decode("latin-1", "ignore").split("\r\n")
                            req = head[0].split(" ")
                            hdr = {h.split(":", 1)[0].lower(): h.split(":", 1)[1].strip() for h in head[1:] if ":" in h}
                            http.append({"method": req[0], "path": req[1] if len(req) > 1 else "/",
                                         "host": hdr.get("host", ip.dst), "user_agent": hdr.get("user-agent", ""),
                                         "dst": ip.dst, "port": pkt[TCP].dport,
                                         "time": round(float(pkt.time) - since, 1),
                                         "body_bytes": len(payload.split(b"\r\n\r\n", 1)[1]) if b"\r\n\r\n" in payload else 0})
                        elif payload[:1] == b"\x16":
                            name = _sni(payload)
                            if name:
                                sni_hits[name] += 1
                                ip_to_domain.setdefault(ip.dst, name)
            except Exception as exc:  # corrupt pcap should not kill the whole report
                note = f"pcap parse error: {str(exc)[:120]}"
    elif pcap is None:
        note = "Emulator was already running, so no pcap could be captured (socket sampling only)."
    else:
        note = "No pcap produced by the emulator."

    attributed_ips = {k[1] for k in (sampler.seen if sampler else {})}
    names = set(dns) | set(sni_hits) | {h["host"].split(":")[0].lower() for h in http}
    domains = []
    for name in sorted(names):
        resolved = sorted(ip for ip, d in ip_to_domain.items() if d == name)
        domains.append({"domain": name, "dns_queries": dns[name]["count"] if name in dns else 0,
                        "tls_hellos": sni_hits.get(name, 0), "resolved_ips": resolved[:5],
                        "noise": _is_noise(name), "attributed": bool(set(resolved) & attributed_ips)})
    connections = list(sampler.seen.values()) if sampler else []
    for c in connections:
        c["domain"] = ip_to_domain.get(c["ip"], "")

    # ---- indicators ----
    indicators = []
    real = [d for d in domains if not d["noise"]]
    plain = [h for h in http if not _is_noise(h["host"].split(":")[0].lower())]
    posts = [h for h in plain if h["method"] in {"POST", "PUT"}]
    if posts:
        indicators.append(indicator("network", "high", "Data sent over cleartext HTTP (POST/PUT)",
                                    "Request bodies leave the device unencrypted: possible data exfiltration.",
                                    [f'{h["method"]} http://{h["host"]}{h["path"]}' for h in posts[:5]], "T1437"))
    elif plain:
        indicators.append(indicator("network", "low", "Unencrypted HTTP traffic observed", "",
                                    [f'{h["method"]} http://{h["host"]}{h["path"]}' for h in plain[:5]], "T1437"))
    generated = [d["domain"] for d in real if _looks_generated(d["domain"])]
    if generated:
        indicators.append(indicator("network", "medium", "High-entropy domain names (possible DGA)",
                                    "Randomly looking domains are typical for domain-generation algorithms.", generated[:5], "T1568"))
    for d in real:
        for suffix, reason in SUSPICIOUS_DOMAINS.items():
            if d["domain"] == suffix or d["domain"].endswith("." + suffix):
                indicators.append(indicator("network", "high", f"Contacted {d['domain']}", reason, [d["domain"]], "T1102"))
    bad_ports = [f'{c["ip"]}:{c["port"]} ({SUSPICIOUS_PORTS[c["port"]]})' for c in connections if c["port"] in SUSPICIOUS_PORTS]
    if bad_ports:
        indicators.append(indicator("network", "high", "Connection to a suspicious port", "", bad_ports, "T1571"))
    direct = [f'{c["ip"]}:{c["port"]}' for c in connections if not c["domain"] and c["port"] not in (53, 123)]
    if direct:
        indicators.append(indicator("network", "medium", "Direct-to-IP connections (no DNS lookup)",
                                    "Hard-coded IP addresses are common for C2 servers.", direct[:6], "T1071"))
    if len(real) >= 10:
        indicators.append(indicator("network", "low", "Contacted many distinct domains", f"{len(real)} non-system domains."))

    return {"pcap_available": packets > 0, "note": note, "packets": packets, "bytes_sent": tx,
            "bytes_received": rx, "domains": domains, "http_requests": http, "connections": connections,
            "indicators": indicators}
