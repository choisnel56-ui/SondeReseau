"""Sonde Réseau : analyseur de trafic local (capture via Npcap + scapy, interface web).

Lancer :  python sonde.py   puis ouvrir http://127.0.0.1:8765
"""
import io
import json
import os
import re
import struct
import sys
import tempfile
import threading
import time
import webbrowser
from collections import defaultdict
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

import psutil
from scapy.all import conf, get_working_ifaces
from scapy.utils import RawPcapReader

from decode import decode

HERE = os.path.dirname(os.path.abspath(__file__))
PORT = 8765
MAX_PACKETS = 300_000
LINKTYPES = {"Ether": 1, "Loopback": 0}
LINK_FROM_DLT = {1: "Ether", 0: "Loopback", 108: "Loopback"}


# --------------------------------------------------------------------------- état
class State:
    def __init__(self):
        self.lock = threading.Lock()
        self.reset()
        self.running = False
        self.iface = None
        self.thread = None
        self.error = None
        self.local_ips = set()
        self.refresh_local_ips()
        self.proc_map = {}
        self.proc_time = 0

    def reset(self):
        self.packets = []  # (id, ts, raw, link, summary)
        self.first_id = 1
        self.next_id = 1
        self.t0 = None
        self.total_bytes = 0
        self.flows = {}
        self.names = {}  # ip -> nom (DNS / SNI)
        self.proto_stats = defaultdict(lambda: [0, 0])
        self.rate = defaultdict(lambda: [0, 0])  # seconde -> [entrant, sortant]
        self.dropped = 0

    def refresh_local_ips(self):
        ips = set()
        for addrs in psutil.net_if_addrs().values():
            for a in addrs:
                if a.family.name in ("AF_INET", "AF_INET6"):
                    ips.add(a.address.split("%")[0])
        self.local_ips = ips


S = State()


# --------------------------------------------------------------------------- processus
def refresh_processes():
    if time.time() - S.proc_time < 2:
        return
    S.proc_time = time.time()
    m = {}
    names = {}
    try:
        for c in psutil.net_connections(kind="inet"):
            if not c.laddr or not c.pid:  # pid 0 = connexions fermées (TIME_WAIT)
                continue
            if c.pid not in names:
                try:
                    names[c.pid] = psutil.Process(c.pid).name().removesuffix(".exe")
                except (psutil.Error, OSError):
                    names[c.pid] = "pid %d" % c.pid
            kind = "TCP" if c.type == 1 else "UDP"
            m[(kind, c.laddr.port)] = names[c.pid]
    except (psutil.Error, OSError):
        return
    S.proc_map.update(m)


# --------------------------------------------------------------------------- ingestion
def ingest(raw, ts, link):
    s = decode(raw, link)
    n = len(raw)
    with S.lock:
        if S.t0 is None:
            S.t0 = ts
        pid = S.next_id
        S.next_id += 1
        S.packets.append((pid, ts, raw, link, s))
        if len(S.packets) > MAX_PACKETS:
            cut = MAX_PACKETS // 10
            del S.packets[:cut]
            S.first_id = S.packets[0][0]
            S.dropped += cut
        S.total_bytes += n
        ps = S.proto_stats[s.proto]
        ps[0] += 1
        ps[1] += n
        if s.names:
            for ip, name in s.names:
                S.names[ip] = name
        out = s.ip_src in S.local_ips
        inc = s.ip_dst in S.local_ips
        sec = int(ts)
        if out and not inc:
            S.rate[sec][1] += n
        else:
            S.rate[sec][0] += n
        if s.ip_src and s.ip_dst:
            if out:
                lip, lport, rip, rport, outgoing = s.ip_src, s.sport, s.ip_dst, s.dport, True
            elif inc:
                lip, lport, rip, rport, outgoing = s.ip_dst, s.dport, s.ip_src, s.sport, False
            else:
                a, b = (s.ip_src, s.sport), (s.ip_dst, s.dport)
                (lip, lport), (rip, rport) = sorted([a, b], key=str)
                outgoing = (lip, lport) == a
            if s.sni and rip:
                S.names.setdefault(rip, s.sni)
            key = (s.l4 or s.proto, lip, lport, rip, rport)
            f = S.flows.get(key)
            if f is None:
                f = S.flows[key] = {"l4": s.l4 or s.proto, "lip": lip, "lport": lport, "rip": rip, "rport": rport,
                                    "app": s.proto, "pk": 0, "out": 0, "in": 0, "first": ts, "last": ts,
                                    "proc": None}
            f["pk"] += 1
            f["out" if outgoing else "in"] += n
            f["last"] = ts
            if f["app"] in ("TCP", "UDP") and s.proto not in ("TCP", "UDP"):
                f["app"] = s.proto
            if f["app"] == "TCP" and s.proto == "TCP" and (s.sport in (443,) or s.dport in (443,)):
                f["app"] = "HTTPS"


def capture_loop(iface, bpf):
    sock = None
    try:
        sock = conf.L2listen(iface=iface, filter=bpf or None, promisc=True)
        link = None
        while S.running:
            try:
                cls, raw, ts = sock.recv_raw()
            except Exception as e:  # interface débranchée, etc.
                S.error = "Capture interrompue : %s" % e
                break
            if raw is None:
                continue
            if link is None:
                link = getattr(cls, "__name__", "Ether")
            ingest(raw, ts if ts else time.time(), link)
    except Exception as e:
        S.error = "Impossible de démarrer la capture : %s" % e
    finally:
        S.running = False
        if sock is not None:
            try:
                sock.close()
            except Exception:
                pass


# --------------------------------------------------------------------------- filtre d'affichage
PROTO_WORDS = {"eth", "arp", "ip", "ipv6", "tcp", "udp", "icmp", "icmpv6", "igmp", "dns", "mdns", "llmnr", "dhcp",
               "tls", "http", "https", "quic", "ssh", "ssdp", "ntp", "nbns", "smb", "rdp", "rst", "stun", "esp",
               "gre", "lldp", "vlan", "llc", "wireguard", "netbios", "rpc", "ftp", "smtp", "imap", "imaps", "pop3",
               "snmp", "dhcpv6", "ws-discovery", "ike", "ipsec", "mqtt", "eapol"}
CMP = re.compile(r"^([a-z0-9_.]+)\s*(==|!=|>=|<=|>|<|~)\s*(.+)$")


def _text(p):
    s = p[4]
    return ("%s %s %s %s %s %s" % (s.src, s.dst, s.proto, s.info, S.names.get(s.ip_src, ""),
                                   S.names.get(s.ip_dst, ""))).lower()


def _term(t):
    m = CMP.match(t)
    if m:
        field, op, val = m.group(1), m.group(2), m.group(3).strip().strip('"').lower()

        def cmp(a, b):
            if op in ("==",):
                return a == b
            if op == "!=":
                return a != b
            if op == "~":
                return b in a
            try:
                a, b = float(a), float(b)
            except (TypeError, ValueError):
                return False
            return {">": a > b, "<": a < b, ">=": a >= b, "<=": a <= b}[op]

        def anyof(vals):
            vals = [str(v).lower() for v in vals if v is not None]
            if op == "!=":
                return all(v != val for v in vals)
            return any(cmp(v, val) for v in vals)

        getters = {
            "ip": lambda s: (s.ip_src, s.ip_dst), "ip.addr": lambda s: (s.ip_src, s.ip_dst),
            "addr": lambda s: (s.src, s.dst),
            "ip.src": lambda s: (s.ip_src,), "src": lambda s: (s.src,),
            "ip.dst": lambda s: (s.ip_dst,), "dst": lambda s: (s.dst,),
            "port": lambda s: (s.sport, s.dport), "tcp.port": lambda s: (s.sport, s.dport) if s.l4 == "TCP" else (),
            "udp.port": lambda s: (s.sport, s.dport) if s.l4 == "UDP" else (),
            "sport": lambda s: (s.sport,), "dport": lambda s: (s.dport,),
            "proto": lambda s: (s.proto,), "info": lambda s: (s.info,),
            "host": lambda s: (S.names.get(s.ip_src), S.names.get(s.ip_dst), s.sni),
            "sni": lambda s: (s.sni,),
        }
        if field in ("len", "frame.len", "length"):
            return lambda p: cmp(len(p[2]), val)
        if field not in getters:
            raise ValueError("champ inconnu : %s" % field)
        g = getters[field]
        return lambda p: anyof(g(p[4]))
    w = t.lower().strip('"')
    if w in PROTO_WORDS:
        return lambda p: w in p[4].protos or p[4].proto.lower() == w
    return lambda p: w in _text(p)


def compile_filter(text):
    text = (text or "").strip()
    if not text:
        return None
    text = re.sub(r"\s*(==|!=|>=|<=|~)\s*", r"\1", text)
    text = re.sub(r"(?<![=!<>])\s*([<>])\s*(?!=)", r"\1", text)
    groups = re.split(r"\s+(?:or|\|\|)\s+", text, flags=re.I)
    compiled = []
    for g in groups:
        terms, neg = [], False
        for tok in re.split(r"\s+", g.strip()):
            if not tok or tok.lower() in ("and", "&&"):
                continue
            if tok.lower() == "not":
                neg = not neg
                continue
            n = neg
            while tok.startswith("!") and not tok.startswith("!="):
                n = not n
                tok = tok[1:]
            fn = _term(tok)
            terms.append((lambda f, inv: (lambda p: f(p) != inv))(fn, n))
            neg = False
        if terms:
            compiled.append(terms)
    return lambda p: any(all(t(p) for t in grp) for grp in compiled)


# --------------------------------------------------------------------------- vues JSON
def row(p):
    pid, ts, raw, link, s = p
    return [pid, round(ts - (S.t0 or ts), 6), s.src, s.dst, s.proto, len(raw), s.info,
            "rst" if "rst" in s.protos else "tls" if "tls" in s.protos else re.sub(r"[^a-z0-9]", "-", s.proto.lower())]


def api_packets(q):
    after = int(q.get("after", ["0"])[0])
    limit = min(int(q.get("limit", ["3000"])[0]), 10000)
    flt = compile_filter(q.get("filter", [""])[0])
    with S.lock:
        start = max(0, after - S.first_id + 1)
        sel = S.packets[start:]
        last = S.next_id - 1
    if flt:
        sel = [p for p in sel if flt(p)]
    total = len(sel)
    sel = sel[-limit:]
    return {"rows": [row(p) for p in sel], "last": last, "skipped": total - len(sel)}


def api_names(q):
    ips = q.get("ips", [""])[0].split(",")
    return {ip: S.names[ip] for ip in ips if ip in S.names}


def fmt_proc(f):
    if f["proc"] is None and f["l4"] in ("TCP", "UDP") and f["lip"] in S.local_ips:
        f["proc"] = S.proc_map.get((f["l4"], f["lport"]))
    return f["proc"]


def api_stats(q):
    refresh_processes()
    now = time.time()
    with S.lock:
        flows = list(S.flows.values())
        rate = [[sec, v[0], v[1]] for sec in range(int(now) - 120, int(now) + 1) for v in [S.rate.get(sec, (0, 0))]]
        protos = sorted(([k, v[0], v[1]] for k, v in S.proto_stats.items()), key=lambda x: -x[2])
        total_pk = S.next_id - 1
        total_b = S.total_bytes
        # nettoyage des vieilles secondes
        for sec in [k for k in S.rate if k < now - 600]:
            del S.rate[sec]
    hosts = defaultdict(lambda: [0, 0, 0])
    apps = defaultdict(lambda: [0, 0])
    for f in flows:
        h = hosts[f["rip"]]
        h[0] += f["in"]
        h[1] += f["out"]
        h[2] += f["pk"]
        a = apps[fmt_proc(f) or "(inconnu)"]
        a[0] += f["in"]
        a[1] += f["out"]
    top_hosts = sorted(hosts.items(), key=lambda kv: -(kv[1][0] + kv[1][1]))[:15]
    top_apps = sorted(apps.items(), key=lambda kv: -(kv[1][0] + kv[1][1]))[:12]
    sort = q.get("sort", ["last"])[0]
    keyf = {"bytes": lambda f: -(f["in"] + f["out"]), "pk": lambda f: -f["pk"]}.get(sort, lambda f: -f["last"])
    flows_out = []
    for f in sorted(flows, key=keyf)[:600]:
        flows_out.append([f["l4"], f["app"], fmt_proc(f) or "", f["lip"], f["lport"], f["rip"], f["rport"],
                          S.names.get(f["rip"], ""), f["pk"], f["in"], f["out"], round(f["first"] - (S.t0 or 0), 1),
                          round(now - f["last"], 1)])
    return {
        "running": S.running, "iface": S.iface, "error": S.error, "packets": total_pk, "bytes": total_b,
        "kept": len(S.packets), "dropped": S.dropped, "rate": rate, "protos": protos[:20],
        "hosts": [[ip, S.names.get(ip, ""), v[0], v[1], v[2]] for ip, v in top_hosts],
        "apps": [[k, v[0], v[1]] for k, v in top_apps], "flows": flows_out, "nflows": len(flows),
        "elapsed": round((now - S.t0) if S.t0 and S.running else 0, 1),
    }


def find_packet(pid):
    with S.lock:
        i = pid - S.first_id
        if 0 <= i < len(S.packets):
            return S.packets[i]
    return None


def api_packet(pid):
    p = find_packet(pid)
    if not p:
        return {"error": "paquet introuvable"}
    _, ts, raw, link, s = p
    from scapy.layers.l2 import Ether, Loopback
    import scapy.layers.all  # noqa: F401  (charge DNS, DHCP, etc.)
    cls = {"Ether": Ether, "Loopback": Loopback}.get(link, Ether)
    layers = [{"name": "Trame %d : %d octets capturés (%d bits)" % (p[0], len(raw), len(raw) * 8), "start": 0,
               "end": len(raw), "fields": [
                   ["Heure d'arrivée", time.strftime("%d/%m/%Y %H:%M:%S", time.localtime(ts)) + (".%06d" % ((ts % 1) * 1e6))],
                   ["Temps relatif", "%.6f s" % (ts - (S.t0 or ts))],
                   ["Protocoles", " : ".join(_chain(raw, cls))],
               ]}]
    try:
        pkt = cls(raw)
        layer = pkt
        total = len(raw)
        guard = 0
        while layer is not None and layer.__class__.__name__ != "NoPayload" and guard < 20:
            guard += 1
            try:
                own = len(raw) - total
                lb = len(bytes(layer))
                pl = len(bytes(layer.payload)) if layer.payload else 0
                start, end = own, own + max(0, lb - pl)
            except Exception:
                start, end = 0, 0
            fields = []
            for fd in layer.fields_desc:
                try:
                    v = layer.getfieldval(fd.name)
                    r = fd.i2repr(layer, v)
                except Exception:
                    r = "?"
                r = str(r)
                if len(r) > 300:
                    r = r[:300] + " …"
                fields.append([fd.name, r])
            layers.append({"name": layer.name, "start": start, "end": end or start, "fields": fields})
            total -= max(0, end - start)
            layer = layer.payload
    except Exception as e:
        layers.append({"name": "Erreur de dissection", "start": 0, "end": 0, "fields": [["erreur", str(e)]]})
    if s.sni:
        layers.append({"name": "Nom de serveur (SNI / Host)", "start": 0, "end": 0, "fields": [["nom", s.sni]]})
    return {"id": p[0], "hex": raw.hex(), "layers": layers, "summary": row(p)}


def _chain(raw, cls):
    try:
        names, l = [], cls(raw)
        while l is not None and l.__class__.__name__ != "NoPayload":
            names.append(l.__class__.__name__.lower())
            l = l.payload
        return names
    except Exception:
        return ["?"]


def interfaces():
    out = []
    try:
        default = conf.iface.name
    except Exception:
        default = None
    for i in get_working_ifaces():
        ips = [ip for ip in (getattr(i, "ips", {}) or {}).get(4, [])] or ([i.ip] if i.ip else [])
        out.append({"name": i.name, "desc": i.description, "ip": ", ".join(ips[:2]), "default": i.name == default})
    out.sort(key=lambda d: (not d["default"], d["ip"].startswith("169.254") or not d["ip"], d["name"]))
    return out


def start(iface, bpf):
    stop()
    if bpf:
        try:  # validation du filtre BPF
            from scapy.arch.common import compile_filter as cbpf
            cbpf(bpf, iface=iface)
        except Exception as e:
            return {"error": "Filtre de capture invalide : %s" % e}
    with S.lock:
        S.reset()
    S.refresh_local_ips()
    S.iface, S.error, S.running = iface, None, True
    S.thread = threading.Thread(target=capture_loop, args=(iface, bpf), daemon=True)
    S.thread.start()
    time.sleep(0.4)
    return {"ok": not S.error, "error": S.error}


def stop():
    S.running = False
    if S.thread:
        S.thread.join(timeout=2)
        S.thread = None
    return {"ok": True}


def pcap_bytes(ids=None):
    with S.lock:
        pk = list(S.packets)
    links = {p[3] for p in pk}
    lt = LINKTYPES.get(next(iter(links)) if len(links) == 1 else "Ether", 1)
    buf = io.BytesIO()
    buf.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, lt))
    for _, ts, raw, _, _ in pk:
        sec = int(ts)
        buf.write(struct.pack("<IIII", sec, int((ts - sec) * 1e6), len(raw), len(raw)))
        buf.write(raw)
    return buf.getvalue()


def open_pcap(data):
    stop()
    with S.lock:
        S.reset()
    S.refresh_local_ips()
    fd, path = tempfile.mkstemp(suffix=".pcap")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        n = 0
        with RawPcapReader(path) as r:
            link = LINK_FROM_DLT.get(getattr(r, "linktype", 1), "Ether")
            for raw, meta in r:
                if hasattr(meta, "sec"):
                    ts = meta.sec + meta.usec / 1e6
                elif hasattr(meta, "tshigh"):
                    ts = ((meta.tshigh << 32) | meta.tslow) / (meta.tsresol or 1e6)
                    link = LINK_FROM_DLT.get(getattr(meta, "linktype", 1), link)
                else:
                    ts = time.time()
                ingest(raw, ts, link)
                n += 1
        S.iface = "fichier (%d paquets)" % n
        return {"ok": True, "count": n}
    except Exception as e:
        return {"error": "Fichier illisible : %s" % e}
    finally:
        try:
            os.remove(path)
        except OSError:
            pass


# --------------------------------------------------------------------------- serveur HTTP
class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def send(self, code, body, ctype="application/json; charset=utf-8", extra=None):
        if not isinstance(body, (bytes, bytearray)):
            body = json.dumps(body, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlparse(self.path)
        q = parse_qs(u.query)
        try:
            if u.path in ("/", "/index.html"):
                with open(os.path.join(HERE, "web", "index.html"), "rb") as f:
                    return self.send(200, f.read(), "text/html; charset=utf-8")
            if u.path == "/api/interfaces":
                return self.send(200, interfaces())
            if u.path == "/api/packets":
                return self.send(200, api_packets(q))
            if u.path == "/api/stats":
                return self.send(200, api_stats(q))
            if u.path == "/api/names":
                return self.send(200, api_names(q))
            if u.path.startswith("/api/packet/"):
                return self.send(200, api_packet(int(u.path.rsplit("/", 1)[1])))
            if u.path == "/api/export.pcap":
                name = time.strftime("capture-%Y%m%d-%H%M%S.pcap")
                return self.send(200, pcap_bytes(), "application/vnd.tcpdump.pcap",
                                 {"Content-Disposition": 'attachment; filename="%s"' % name})
            self.send(404, {"error": "introuvable"})
        except ValueError as e:
            self.send(400, {"error": str(e)})
        except Exception as e:
            self.send(500, {"error": "%s: %s" % (type(e).__name__, e)})

    def do_POST(self):
        u = urlparse(self.path)
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n) if n else b""
        try:
            if u.path == "/api/open":
                return self.send(200, open_pcap(body))
            data = json.loads(body or b"{}")
            if u.path == "/api/start":
                return self.send(200, start(data.get("iface"), data.get("bpf", "").strip()))
            if u.path == "/api/stop":
                return self.send(200, stop())
            if u.path == "/api/clear":
                with S.lock:
                    S.reset()
                return self.send(200, {"ok": True})
            if u.path == "/api/checkfilter":
                try:
                    compile_filter(data.get("filter", ""))
                    return self.send(200, {"ok": True})
                except ValueError as e:
                    return self.send(200, {"ok": False, "error": str(e)})
            self.send(404, {"error": "introuvable"})
        except Exception as e:
            self.send(500, {"error": "%s: %s" % (type(e).__name__, e)})


def main():
    port = PORT
    for arg in sys.argv[1:]:
        if arg.isdigit():
            port = int(arg)
    srv = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    url = "http://127.0.0.1:%d" % port
    print("Sonde Réseau prête : %s   (Ctrl+C pour quitter)" % url)
    if "--no-browser" not in sys.argv:
        threading.Timer(0.6, lambda: webbrowser.open(url)).start()
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        stop()


if __name__ == "__main__":
    main()
