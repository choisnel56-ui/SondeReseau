"""Décodage rapide des trames (sans scapy) pour la liste des paquets et les statistiques."""
import socket
import struct

TCP_SERVICES = {
    20: "FTP-DATA", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 80: "HTTP", 110: "POP3", 135: "RPC",
    139: "NetBIOS", 143: "IMAP", 443: "HTTPS", 445: "SMB", 465: "SMTPS", 587: "SMTP", 993: "IMAPS",
    995: "POP3S", 1433: "MSSQL", 1883: "MQTT", 3306: "MySQL", 3389: "RDP", 5222: "XMPP", 5228: "Google",
    5432: "PostgreSQL", 5900: "VNC", 6379: "Redis", 8080: "HTTP", 8443: "HTTPS", 9100: "Imprimante",
    27017: "MongoDB", 7680: "WUDO", 1080: "SOCKS",
}
UDP_SERVICES = {
    53: "DNS", 67: "DHCP", 68: "DHCP", 69: "TFTP", 123: "NTP", 137: "NBNS", 138: "NetBIOS", 161: "SNMP",
    443: "QUIC", 500: "IKE", 514: "Syslog", 1900: "SSDP", 3478: "STUN", 3702: "WS-Discovery",
    4500: "IPsec", 5353: "mDNS", 5355: "LLMNR", 19302: "STUN", 51820: "WireGuard", 547: "DHCPv6", 546: "DHCPv6",
}
ETHERTYPES = {0x88CC: "LLDP", 0x888E: "EAPOL", 0x8899: "RRCP", 0x88E1: "HomePlug", 0x893A: "IEEE1905", 0x8100: "VLAN"}
ICMP_TYPES = {0: "Echo (ping) reply", 3: "Destination unreachable", 5: "Redirect", 8: "Echo (ping) request",
              11: "Time-to-live exceeded", 13: "Timestamp request", 14: "Timestamp reply"}
ICMP6_TYPES = {1: "Destination unreachable", 2: "Packet too big", 3: "Time exceeded", 128: "Echo (ping) request",
               129: "Echo (ping) reply", 130: "Multicast listener query", 131: "Multicast listener report",
               133: "Router solicitation", 134: "Router advertisement", 135: "Neighbor solicitation",
               136: "Neighbor advertisement", 143: "Multicast listener report v2"}
DNS_TYPES = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV",
             41: "OPT", 64: "SVCB", 65: "HTTPS", 255: "ANY"}
DHCP_TYPES = {1: "Discover", 2: "Offer", 3: "Request", 4: "Decline", 5: "ACK", 6: "NAK", 7: "Release", 8: "Inform"}
TLS_REC = {0x14: "Change Cipher Spec", 0x15: "Alert", 0x16: "Handshake", 0x17: "Application Data"}
TLS_HS = {1: "Client Hello", 2: "Server Hello", 4: "New Session Ticket", 11: "Certificate", 12: "Server Key Exchange",
          14: "Server Hello Done", 16: "Client Key Exchange", 8: "Encrypted Extensions"}
HTTP_METHODS = (b"GET ", b"POST ", b"PUT ", b"DELETE ", b"HEAD ", b"OPTIONS ", b"PATCH ", b"CONNECT ", b"HTTP/1.")


class Summary:
    __slots__ = ("src", "dst", "sport", "dport", "proto", "l4", "info", "protos", "names", "sni",
                 "flags", "ip_src", "ip_dst")

    def __init__(self):
        self.src = self.dst = ""
        self.ip_src = self.ip_dst = None
        self.sport = self.dport = None
        self.proto = "?"
        self.l4 = None
        self.info = ""
        self.protos = set()
        self.names = None  # [(ip, nom)] appris par DNS
        self.sni = None
        self.flags = 0


def mac(b):
    return ":".join("%02x" % x for x in b)


def ip6(b):
    return socket.inet_ntop(socket.AF_INET6, b)


def decode(data, link):
    s = Summary()
    try:
        if link == "Ether":
            _ether(data, s)
        elif link == "Loopback":
            fam = struct.unpack("<I", data[:4])[0]
            s.protos.add("null")
            if fam == 2:
                _ipv4(data[4:], s)
            elif fam in (24, 28, 30):
                _ipv6(data[4:], s)
        else:
            s.proto = link
    except (struct.error, IndexError, ValueError, OSError):
        if s.proto == "?":
            s.proto = "Malformé"
        s.info = (s.info + " [paquet malformé]").strip()
    return s


def _ether(d, s):
    s.protos.add("eth")
    s.src, s.dst = mac(d[6:12]), mac(d[0:6])
    etype = struct.unpack("!H", d[12:14])[0]
    off = 14
    while etype in (0x8100, 0x88A8):
        s.protos.add("vlan")
        etype = struct.unpack("!H", d[off + 2:off + 4])[0]
        off += 4
    p = d[off:]
    if etype == 0x0800:
        _ipv4(p, s)
    elif etype == 0x86DD:
        _ipv6(p, s)
    elif etype == 0x0806:
        _arp(p, s)
    elif etype < 0x0600:
        s.proto = "LLC"
        s.protos.add("llc")
        s.info = "IEEE 802.3 / LLC"
    else:
        s.proto = ETHERTYPES.get(etype, "0x%04x" % etype)
        s.protos.add(s.proto.lower())
        s.info = "Ethertype 0x%04x" % etype
    if s.dst == "ff:ff:ff:ff:ff:ff" and not s.ip_dst:
        s.dst = "Broadcast"


def _arp(p, s):
    s.proto = "ARP"
    s.protos.add("arp")
    op = struct.unpack("!H", p[6:8])[0]
    sha, spa, tha, tpa = p[8:14], p[14:18], p[18:24], p[24:28]
    spa, tpa = socket.inet_ntoa(spa), socket.inet_ntoa(tpa)
    if op == 1:
        s.info = "Who has %s? Tell %s" % (tpa, spa) if spa != "0.0.0.0" else "ARP Probe %s" % tpa
        if spa == tpa:
            s.info = "Gratuitous ARP for %s" % spa
    elif op == 2:
        s.info = "%s is at %s" % (spa, mac(sha))
    else:
        s.info = "ARP opcode %d" % op


def _ipv4(p, s):
    s.protos.add("ip")
    vihl = p[0]
    ihl = (vihl & 15) * 4
    total = struct.unpack("!H", p[2:4])[0]
    frag = struct.unpack("!H", p[6:8])[0]
    proto = p[9]
    s.ip_src, s.ip_dst = socket.inet_ntoa(p[12:16]), socket.inet_ntoa(p[16:20])
    s.src, s.dst = s.ip_src, s.ip_dst
    body = p[ihl:total] if total >= ihl else p[ihl:]
    if frag & 0x1FFF:
        s.proto = "IPv4"
        s.info = "Fragment IP (offset %d)" % ((frag & 0x1FFF) * 8)
        return
    _l4(proto, body, s)


def _ipv6(p, s):
    s.protos.add("ipv6")
    plen = struct.unpack("!H", p[4:6])[0]
    nh = p[6]
    s.ip_src, s.ip_dst = ip6(p[8:24]), ip6(p[24:40])
    s.src, s.dst = s.ip_src, s.ip_dst
    body = p[40:40 + plen]
    guard = 0
    while nh in (0, 43, 60, 44) and guard < 8:
        guard += 1
        if nh == 44:
            nh, body = body[0], body[8:]
        else:
            nh, body = body[0], body[(body[1] + 1) * 8:]
    _l4(nh, body, s)


def _l4(proto, b, s):
    if proto == 6:
        _tcp(b, s)
    elif proto == 17:
        _udp(b, s)
    elif proto == 1:
        s.proto = "ICMP"
        s.protos.add("icmp")
        t, code = b[0], b[1]
        s.info = ICMP_TYPES.get(t, "Type %d" % t)
        if t in (0, 8):
            ident, seq = struct.unpack("!HH", b[4:8])
            s.info += "  id=0x%04x, seq=%d" % (ident, seq)
        elif code:
            s.info += " (code %d)" % code
    elif proto == 58:
        s.proto = "ICMPv6"
        s.protos.add("icmpv6")
        t = b[0]
        s.info = ICMP6_TYPES.get(t, "Type %d" % t)
        if t in (135, 136) and len(b) >= 24:
            s.info += " pour %s" % ip6(b[8:24])
    elif proto == 2:
        s.proto = "IGMP"
        s.protos.add("igmp")
        s.info = {0x11: "Membership Query", 0x16: "Membership Report v2", 0x22: "Membership Report v3",
                  0x17: "Leave Group"}.get(b[0], "IGMP type 0x%02x" % b[0])
    elif proto == 50:
        s.proto, s.info = "ESP", "ESP (IPsec chiffré)"
        s.protos.add("esp")
    elif proto == 47:
        s.proto, s.info = "GRE", "Tunnel GRE"
        s.protos.add("gre")
    else:
        s.proto = "IP"
        s.info = "Protocole IP %d" % proto


def _tcp(b, s):
    s.l4 = "TCP"
    s.protos.add("tcp")
    sport, dport, seq, ack, offflags, win = struct.unpack("!HHIIHH", b[:16])
    off = (offflags >> 12) * 4
    flags = offflags & 0x1FF
    s.flags = flags
    s.sport, s.dport = sport, dport
    pay = b[off:]
    names = [n for bit, n in ((2, "SYN"), (1, "FIN"), (4, "RST"), (8, "PSH"), (16, "ACK"), (32, "URG")) if flags & bit]
    s.proto = "TCP"
    s.info = "%d → %d [%s] Seq=%d%s Win=%d Len=%d" % (
        sport, dport, ", ".join(names), seq, (" Ack=%d" % ack) if flags & 16 else "", win, len(pay))
    if flags & 4:
        s.protos.add("rst")
    if not pay:
        return
    app = None
    if len(pay) >= 5 and pay[0] in TLS_REC and pay[1] == 3 and pay[2] <= 4:
        app = _tls(pay, s)
    elif pay.startswith(HTTP_METHODS):
        line = pay.split(b"\r\n", 1)[0][:160].decode("latin-1")
        app, s.info = "HTTP", line
        host = _header(pay, b"host")
        if host:
            s.sni = host
    elif pay.startswith(b"SSH-"):
        app, s.info = "SSH", pay.split(b"\r\n", 1)[0][:120].decode("latin-1")
    elif 53 in (sport, dport):
        app = "DNS"
        _dns(pay[2:], s)
    else:
        svc = TCP_SERVICES.get(min(sport, dport)) or TCP_SERVICES.get(dport) or TCP_SERVICES.get(sport)
        if svc and svc not in ("HTTPS", "HTTP"):
            app = svc
    if app:
        s.proto = app
        s.protos.add(app.lower())


def _header(pay, name):
    for line in pay.split(b"\r\n")[1:40]:
        if not line:
            break
        k, _, v = line.partition(b":")
        if k.strip().lower() == name:
            return v.strip().decode("latin-1")
    return None


def _tls(pay, s):
    ver = {1: "TLSv1.0", 2: "TLSv1.1", 3: "TLSv1.2", 4: "TLSv1.3"}.get(pay[2], "TLS")
    parts, off = [], 0
    while off + 5 <= len(pay) and len(parts) < 6:
        rt = pay[off]
        if rt not in TLS_REC:
            break
        ln = struct.unpack("!H", pay[off + 3:off + 5])[0]
        rec = pay[off + 5:off + 5 + ln]
        if rt == 0x16 and rec:
            hs = rec[0]
            name = TLS_HS.get(hs, "Handshake")
            if hs == 1:
                sni = _sni(rec)
                if sni:
                    s.sni = sni
                    name += " (SNI=%s)" % sni
                if b"\x00\x2b" in rec:  # extension supported_versions -> souvent TLS 1.3
                    ver = "TLSv1.3" if b"\x03\x04" in rec else ver
            elif hs == 2 and b"\x00\x2b\x00\x02\x03\x04" in rec:
                ver = "TLSv1.3"
            if ln and ln > 0 and hs not in TLS_HS and pay[2] == 3:
                name = "Encrypted Handshake Message"
            parts.append(name)
        else:
            parts.append(TLS_REC[rt])
        off += 5 + ln
    s.info = ", ".join(dict.fromkeys(parts)) or "Continuation"
    s.protos.add("tls")
    return ver


def _sni(rec):
    try:
        p = 4 + 2 + 32
        p += 1 + rec[p]
        p += 2 + struct.unpack("!H", rec[p:p + 2])[0]
        p += 1 + rec[p]
        end = p + 2 + struct.unpack("!H", rec[p:p + 2])[0]
        p += 2
        while p + 4 <= end:
            et, el = struct.unpack("!HH", rec[p:p + 4])
            if et == 0:
                n = struct.unpack("!H", rec[p + 7:p + 9])[0]
                return rec[p + 9:p + 9 + n].decode("ascii", "replace")
            p += 4 + el
    except (struct.error, IndexError):
        pass
    return None


def _udp(b, s):
    s.l4 = "UDP"
    s.protos.add("udp")
    sport, dport, ln = struct.unpack("!HHH", b[:6])
    s.sport, s.dport = sport, dport
    pay = b[8:ln] if ln >= 8 else b[8:]
    s.proto = "UDP"
    s.info = "%d → %d Len=%d" % (sport, dport, len(pay))
    ports = (sport, dport)
    app = None
    if 53 in ports or 5353 in ports or 5355 in ports:
        app = "mDNS" if 5353 in ports else "LLMNR" if 5355 in ports else "DNS"
        _dns(pay, s)
        s.protos.add("dns")
    elif 67 in ports or 68 in ports:
        app = "DHCP"
        s.info = "DHCP"
        i = 240
        while i + 2 <= len(pay) and pay[i] != 255:
            if pay[i] == 0:
                i += 1
                continue
            if pay[i] == 53:
                s.info = "DHCP %s  - Transaction ID 0x%s" % (DHCP_TYPES.get(pay[i + 2], "?"), pay[4:8].hex())
                break
            i += 2 + pay[i + 1]
    elif 443 in ports and pay:
        app = "QUIC"
        if pay[0] & 0x80:
            kind = {0: "Initial", 1: "0-RTT", 2: "Handshake", 3: "Retry"}.get((pay[0] >> 4) & 3)
            s.info = "QUIC %s, DCID=%s" % (kind, pay[6:6 + pay[5]].hex()[:16] if len(pay) > 6 else "")
        else:
            s.info = "QUIC Protected Payload (short header)"
    elif 1900 in ports:
        app = "SSDP"
        s.info = pay.split(b"\r\n", 1)[0][:120].decode("latin-1")
    elif 123 in ports:
        app = "NTP"
        s.info = "NTP " + {3: "client", 4: "server"}.get(pay[0] & 7 if pay else 0, "")
    else:
        app = UDP_SERVICES.get(dport) or UDP_SERVICES.get(sport)
    if app:
        s.proto = app
        s.protos.add(app.lower())


def _name(m, off, depth=0):
    labels = []
    jumped_to = None
    guard = 0
    while guard < 64:
        guard += 1
        ln = m[off]
        if ln == 0:
            off += 1
            break
        if ln & 0xC0 == 0xC0:
            ptr = struct.unpack("!H", m[off:off + 2])[0] & 0x3FFF
            if jumped_to is None:
                jumped_to = off + 2
            off = ptr
            continue
        labels.append(m[off + 1:off + 1 + ln].decode("ascii", "replace"))
        off += 1 + ln
    return ".".join(labels) or "<Root>", (jumped_to if jumped_to is not None else off)


def _dns(m, s):
    tid, flags, qd, an = struct.unpack("!HHHH", m[:8])
    off = 12
    qname, qtype = "", 0
    for _ in range(min(qd, 4)):
        qname, off = _name(m, off)
        qtype = struct.unpack("!H", m[off:off + 2])[0]
        off += 4
    resp = flags & 0x8000
    rcode = flags & 15
    txt = "Standard query%s 0x%04x %s %s" % (" response" if resp else "", tid, DNS_TYPES.get(qtype, qtype), qname)
    if resp and rcode == 3:
        txt += " — No such name"
    answers = []
    names = []
    for _ in range(min(an, 20)):
        _, off = _name(m, off)
        t, _c, _ttl, rdl = struct.unpack("!HHIH", m[off:off + 10])
        off += 10
        rd = m[off:off + rdl]
        if t == 1 and rdl == 4:
            ip = socket.inet_ntoa(rd)
            answers.append("A " + ip)
            names.append((ip, qname))
        elif t == 28 and rdl == 16:
            ip = ip6(rd)
            answers.append("AAAA " + ip)
            names.append((ip, qname))
        elif t == 5:
            answers.append("CNAME " + _name(m, off)[0])
        off += rdl
    if answers:
        txt += " " + " ".join(answers[:4]) + (" …" if len(answers) > 4 else "")
    s.info = txt
    if names:
        s.names = names
