#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""portwatch - which ports of this computer can be reached from the network, and why

  portwatch               overview
  portwatch --json        the same for the widget and for scripts
  portwatch --init        with --json: if nothing is saved yet, save everything that needs no attention
  portwatch --save        add the whole current state to the known items
  portwatch --known ID    mark one item as known (ids are in --json); can be repeated
  portwatch --forget ID   the opposite: report the item again
  portwatch --live        read the rules of Docker from the kernel (asks for sudo)

It only reads and needs no root: rules come from the configuration (/etc/ufw, firewalld, systemd
units that fill DOCKER-USER), not from the kernel. What it does not understand counts as reachable:
rather a false alarm than false calm.

Known items:        ~/.local/state/portwatch/known.json (delete it to start again)
                    A known port is reported again when it gets more open than it was.
                    Another port of the same program, let in by the same named rule, is not reported.
Ignored denials:    ~/.config/portwatch/apparmor-ignore, one regular expression per line,
                    matched against "profile|operation|target"
Exit code:          0 = fine, 1 = something needs attention, 2 = error
"""
import argparse
import datetime
import fcntl
import glob
import ipaddress
import itertools
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

HOME = Path.home()
STATE = Path(os.environ.get("XDG_STATE_HOME") or HOME / ".local/state") / "portwatch/known.json"
IGNORE = Path(os.environ.get("XDG_CONFIG_HOME") or HOME / ".config") / "portwatch/apparmor-ignore"
DAYS = 7
ANY = ("0.0.0.0/0", "::/0")

TEXTS = {
    "loopback": "",
    "no_network": "no network connected",
    "fw_none": "no firewall is running",
    "fw_off": "{fw} is off",
    "fw_unreadable": "the ufw rules cannot be read",
    "fw_unknown": "the nftables rules are not understood",
    "ufw_no_v6": "ufw does not cover IPv6",
    "ufw_base": "built-in ufw rule",
    "allowed": "allowed in {fw}",
    "denied": "denied in {fw}",
    "blocked": "blocked by {by}",
    "default_allow": "{fw} lets everything in by default",
    "docker_open": "Docker bypasses the firewall and nothing blocks it on {iface}",
    "docker_silent": "Docker is running but does not answer, container names are missing",
    "unknown_rules": "{count} DOCKER-USER rule(s) could not be read and are ignored",
}


def why(code, **param):
    return {"code": code, "param": param}


def text(reason):
    param = reason["param"]
    s = TEXTS[reason["code"]].format(**param)
    if param.get("name"):
        s += f" ({param['name']})"
    if param.get("src"):
        s += f", only from {param['src']}"
    return s


def fail(message):
    print(f"portwatch: {message}", file=sys.stderr)
    sys.exit(2)


def run(*cmd, timeout=15):
    """Output of a command, or None if it failed."""
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, env={**os.environ, "LC_ALL": "C.UTF-8"})
    except (OSError, subprocess.TimeoutExpired):
        return None
    return r.stdout if r.returncode == 0 else None


def read(path):
    try:
        return Path(path).read_text(errors="replace")
    except OSError:
        return None


def is_active(unit):
    return (run("systemctl", "show", "-P", "ActiveState", unit) or "").strip() == "active"


def in_net(addr, net):
    try:
        return ipaddress.ip_address(addr) in ipaddress.ip_network(net, strict=False)
    except ValueError:
        return False


def port_in(port, spec):
    """'80', '80,443', '1714:1764' or '1714-1764'"""
    if spec == "any":
        return True
    for part in spec.split(","):
        lo, _, hi = part.replace("-", ":").partition(":")
        if lo.isdigit() and int(lo) <= port <= int(hi or lo):
            return True
    return False


def iface_in(iface, spec):
    """Interface as iptables sees it: None = all, 'ppp+' = everything that starts with ppp."""
    return spec is None or spec == iface or (spec.endswith("+") and iface.startswith(spec[:-1]))


def exposure(reason, intended):
    """How open a reachable port is: (0, source) = only from there, (1, "") = allowed, (2, "") = unprotected"""
    src = reason["param"].get("src", "")
    return (2, "") if not intended else (0, src) if src else (1, "")


# --- network -------------------------------------------------------------------

# Bridges of containers and virtual machines; any other bridge (br0) leads to the network
INNER = re.compile(r"docker\d+|br-[0-9a-f]{12}|virbr\d+|podman\d+|cni\d+|cni-podman\d+|lxcbr\d+|lxdbr\d+|incusbr\d+")


def external_ifaces():
    """{interface: [addresses]} for active interfaces that lead out: LAN, Wi-Fi, VPN."""
    out = {}
    for link in json.loads(run("ip", "-j", "-d", "addr") or "[]"):
        name, kind = link.get("ifname", "lo"), link.get("linkinfo", {}).get("info_kind", "")
        if name == "lo" or kind in ("veth", "dummy") or INNER.fullmatch(name) or link.get("master"):
            continue
        addrs = [a["local"] for a in link.get("addr_info", []) if "local" in a]
        if addrs and link.get("operstate") != "DOWN":
            out[name] = addrs
    return out


def dynamic_range():
    lo, hi = (read("/proc/sys/net/ipv4/ip_local_port_range") or "32768 60999").split()
    return int(lo), int(hi)


# --- firewalls -------------------------------------------------------------------
# check() answers (reachable, reason, intended) for one port on one interface

class Ufw:
    name, on = "ufw", True

    def __init__(self):
        default = read("/etc/default/ufw") or ""
        m = re.search(r'^DEFAULT_INPUT_POLICY="?(\w+)', default, re.M)
        self.drop = bool(m) and m.group(1) in ("DROP", "REJECT")
        self.v6 = bool(re.search(r"^IPV6=yes", default, re.M | re.I))
        files = {(4, "base"): "before.rules", (6, "base"): "before6.rules", (4, "user"): "user.rules", (6, "user"): "user6.rules"}
        text = {k: read("/etc/ufw/" + f) for k, f in files.items()}
        # Debian and Ubuntu keep the rules readable for root only
        self.readable = all(v is not None or not os.path.exists("/etc/ufw/" + files[k]) for k, v in text.items())
        self.base = {fam: self._base(text[fam, "base"] or "") for fam in (4, 6)}
        self.user = {fam: self._user(text[fam, "user"] or "") for fam in (4, 6)}

    @staticmethod
    def _base(text):
        """Built-in rules with a target port (mDNS, UPnP, DHCP)."""
        rules = []
        for line in text.splitlines():
            if re.match(r"-A ufw6?-before-input .*--dport .*-j ACCEPT", line):
                w = shlex.split(line)
                opt = {w[i]: w[i + 1] for i in range(len(w) - 1) if w[i].startswith("-")}
                rules.append((opt.get("-p"), opt["--dport"], opt.get("-d")))
        return rules

    @staticmethod
    def _user(text):
        """Lines '### tuple ### allow udp 1714:1764 0.0.0.0/0 any 0.0.0.0/0 [app -] in[_iface]'."""
        rules = []
        for line in text.splitlines():
            if not line.startswith("### tuple ###"):
                continue
            w = [x for x in line.split()[3:] if not x.startswith("comment=")]
            if len(w) < 7 or w[0].startswith("route:"):
                continue
            direction, _, iface = w[-1].partition("_")
            if direction == "in":
                rules.append({"action": w[0].split("_")[0], "proto": w[1], "dport": w[2], "dst": w[3], "sport": w[4],
                              "src": w[5], "iface": iface or None,
                              "app": w[6].replace("%20", " ") if len(w) >= 9 and w[6] != "-" else None})
        return rules

    def check(self, proto, port, fam, iface, addr):
        if fam == 6 and not self.v6:
            return True, why("ufw_no_v6"), False
        if not self.readable:
            return True, why("fw_unreadable"), True      # one warning for all, not one per port
        for p, dport, dst in self.base[fam]:
            if p == proto and port_in(port, dport) and (dst is None or addr is None or in_net(addr, dst)):
                return True, why("ufw_base"), True
        for r in self.user[fam]:
            if r["proto"] not in (proto, "any") or not port_in(port, r["dport"]) or r["iface"] not in (None, iface):
                continue
            any_dst = r["dst"] in ANY
            if not any_dst and addr is not None and not in_net(addr, r["dst"]):
                continue
            any_src = r["src"] in ANY and r["sport"] == "any"
            if r["action"] in ("allow", "limit"):
                param = {"fw": "ufw"}
                if r["app"]:
                    param["name"] = r["app"]
                if not any_src:
                    param["src"] = r["src"]
                return True, why("allowed", **param), True
            if any_src and (any_dst or addr is not None):
                return False, why("denied", fw="ufw"), True
        if self.drop:
            return False, why("blocked", by="ufw"), True
        return True, why("default_allow", fw="ufw"), False

    def block(self, proto, port, reason):
        return f"sudo ufw prepend deny {port}/{proto}"

    def warnings(self):
        if self.readable:
            return []
        return [dict(why("fw_unreadable"), fix="sudo chmod o+r /etc/ufw/before.rules /etc/ufw/before6.rules"
                                                " /etc/ufw/user.rules /etc/ufw/user6.rules")]


class Firewalld:
    name, on = "firewalld", True

    def __init__(self):
        self.zones = self._zones(run("firewall-cmd", "--list-all-zones") or "")
        self.default = (run("firewall-cmd", "--get-default-zone") or "").strip()
        self.services = {}

    @staticmethod
    def _zones(text):
        zones, zone, key = {}, None, None
        for line in text.splitlines():
            if line and not line[0].isspace():
                name, _, flags = line.partition(" ")
                zone = zones[name] = {"active": "active" in flags, "rich rules": []}
                key = None
            elif zone is not None and line.strip():
                m = re.match(r"  ([a-z][a-z -]*):\s*(.*)$", line)
                if m:
                    key = m.group(1)
                    if key != "rich rules":
                        zone[key] = m.group(2).split()
                    elif m.group(2):
                        zone[key].append(m.group(2))
                elif key == "rich rules":
                    zone[key].append(line.strip())
        return zones

    def _service(self, name):
        """Ports of a service as [(ports, proto)]"""
        if name not in self.services:
            xml = read(f"/etc/firewalld/services/{name}.xml") or read(f"/usr/lib/firewalld/services/{name}.xml")
            ports = []
            try:
                root = ET.fromstring(xml)
                ports = [(p.get("port") or "any", p.get("protocol")) for p in root.findall("port")]
                for inc in root.findall("include"):
                    ports += self._service(inc.get("service"))
            except (ET.ParseError, TypeError):
                for line in (run("firewall-cmd", f"--info-service={name}") or "").splitlines():
                    if line.strip().startswith("ports:"):
                        ports = [tuple(p.split("/")) for p in line.split()[1:]]
            self.services[name] = ports
        return self.services[name]

    def _zone(self, name, proto, port, fam):
        """Verdict of one zone, or None when nothing in it matches"""
        z = self.zones[name]
        allowed = None
        for rule in z["rich rules"]:
            if f'family="ipv{10 - fam}"' in rule or " destination " in rule:
                continue
            p = re.search(r' port port="([\d-]+)" protocol="(\w+)"', rule)
            s = re.search(r' service name="([^"]+)"', rule)
            if p:
                hit = p.group(2) == proto and port_in(port, p.group(1))
            elif s:
                hit = any(b == proto and port_in(port, a) for a, b in self._service(s.group(1)))
            else:                   # the whole rule is about a source, not a port
                hit = not re.search(r" (protocol|icmp-\w+|masquerade|forward-port|source-port)\b", rule)
            if not hit:
                continue
            src = re.search(r'source (?:address|ipset|mac)="([^"]+)"', rule)
            if re.search(r"\b(reject|drop)\b", rule):
                if not src:
                    return False, why("denied", fw="firewalld", zone=name), True
            elif re.search(r"\baccept\b", rule):
                allowed = allowed or why("allowed", fw="firewalld", zone=name, **({"src": src.group(1)} if src else {}))
        for s in z.get("services", []):
            if any(b == proto and port_in(port, a) for a, b in self._service(s)):
                return True, why("allowed", fw="firewalld", name=s, zone=name), True
        if any(x.partition("/")[2] == proto and port_in(port, x.partition("/")[0]) for x in z.get("ports", [])):
            return True, why("allowed", fw="firewalld", zone=name), True
        if allowed:
            return True, allowed, True
        if z.get("target") == ["ACCEPT"]:
            return True, why("default_allow", fw="firewalld", zone=name), False
        return None

    def check(self, proto, port, fam, iface, addr):
        name = next((n for n, z in self.zones.items() if any(iface_in(iface, i) for i in z.get("interfaces", []))), self.default)
        if name not in self.zones:
            return True, why("default_allow", fw="firewalld"), False
        verdict = self._zone(name, proto, port, fam)
        if verdict:
            return verdict
        for n, z in self.zones.items():             # zones bound to a source, e.g. trusted: 192.168.1.0/24
            if n != name and z["active"] and z.get("sources"):
                verdict = self._zone(n, proto, port, fam)
                if verdict and verdict[0]:
                    verdict[1]["param"]["src"] = ", ".join(z["sources"])
                    return verdict
        return False, why("blocked", by="firewalld"), True

    def block(self, proto, port, reason):
        zone = reason["param"].get("zone", "")
        if not re.fullmatch(r"[\w-]+", zone):
            return ""
        # both, because --reload would throw away the rules of DOCKER-USER
        rule = f"--zone={zone} --add-rich-rule='rule port port=\"{port}\" protocol=\"{proto}\" reject'"
        return f"sudo firewall-cmd {rule} && sudo firewall-cmd --permanent {rule}"

    def warnings(self):
        return []


class NoFirewall:
    """Firewall switched off, missing, or one this script cannot read."""
    def __init__(self, code, fix="", **param):
        self.name, self.on = param.get("fw", ""), code == "fw_unknown"
        self.reason, self.fix = why(code, **param), fix

    def check(self, *_):
        return True, self.reason, self.on

    def block(self, *_):
        return self.fix

    def warnings(self):
        return [dict(self.reason, fix=self.fix)]


def firewall():
    enabled = re.search(r"^ENABLED=yes", read("/etc/ufw/ufw.conf") or "", re.M | re.I)
    if enabled and is_active("ufw"):
        return Ufw()
    if is_active("firewalld"):
        fw = Firewalld()
        return fw if fw.zones else NoFirewall("fw_off", fw="firewalld")
    if is_active("nftables") or is_active("iptables"):
        return NoFirewall("fw_unknown")
    if shutil.which("ufw") or os.path.exists("/usr/sbin/ufw"):
        return NoFirewall("fw_off", "sudo systemctl enable --now ufw && sudo ufw enable", fw="ufw")
    if shutil.which("firewall-cmd"):
        return NoFirewall("fw_off", "sudo systemctl enable --now firewalld", fw="firewalld")
    return NoFirewall("fw_none")


# --- Docker ----------------------------------------------------------------------

def parse_docker_user(text, source):
    """Blocking rules of the DOCKER-USER chain; also expands shell loops like 'for p in 80 443; do'."""
    loops = {m.group(1): m.group(2).split() for m in re.finditer(r"for (\w+) in ([^;]+);\s*do", text)}
    rules, unknown = [], 0
    for m in re.finditer(r"(?:(\S+)\s+)?(?:-w\s+)?-[IA] DOCKER-USER\s+(.*?)-j (DROP|REJECT)", text):
        whole = f"{m.group(1) or ''} {m.group(2)}"
        names = [v for v in loops if re.search(r"\$\{?%s\b" % v, whole)]
        for combo in itertools.product(*(loops[v] for v in names)):
            s = whole
            for v, val in zip(names, combo):
                s = re.sub(r"\$\{?%s\b\}?" % v, val, s)
            w = s.split()
            rule = {"fam": None, "iface": None, "proto": None, "ports": "any", "source": source}
            loop = next((v for v in names if re.search(r"--dport \$\{?%s\b" % v, whole)), None)
            if loop:                # remembered so that a port can be added to the list
                rule["loop"] = re.search(r"for %s in [^;]+;" % loop, text).group(0)
            if w and w[0].endswith("ip6tables"):
                rule["fam"] = 6
            elif w and w[0].endswith("iptables"):
                rule["fam"] = 4
            if w and not w[0].startswith("-"):
                w = w[1:]
            ok = True
            while w:
                if len(w) >= 2 and w[0] == "-i":
                    rule["iface"] = w[1]
                elif len(w) >= 2 and w[0] == "-p":
                    rule["proto"] = w[1]
                elif len(w) >= 2 and w[0] in ("--dport", "--dports"):
                    rule["ports"] = w[1]
                elif len(w) >= 2 and w[0] == "-m" and w[1] in ("tcp", "udp", "multiport"):
                    pass
                elif w[0][:1].isdigit():    # position after -I
                    w = w[1:]
                    continue
                else:                       # a condition that cannot be judged
                    ok = False
                    break
                w = w[2:]
            if ok:
                rules.append(rule)
            else:
                unknown += 1
    return rules, unknown


def docker_uses_nftables():
    try:
        return json.loads(read("/etc/docker/daemon.json") or "{}").get("firewall-backend") == "nftables"
    except ValueError:
        return False


def docker_user_rules(live):
    rules, unknown = [], 0
    if live:
        for fam, tool in ((4, "iptables"), (6, "ip6tables")):
            r = subprocess.run(["sudo", tool, "-S", "DOCKER-USER"], stdout=subprocess.PIPE, text=True)
            if r.returncode != 0:
                if fam == 4:
                    fail(f"{tool} through sudo failed, try it without --live")
                continue
            got, unk = parse_docker_user(r.stdout, "DOCKER-USER")
            rules += [dict(x, fam=fam) for x in got]
            unknown += unk
        return rules, unknown
    if docker_uses_nftables():              # it has no DOCKER-USER chain
        return [], 0
    for path in sorted(glob.glob("/etc/systemd/system/*.service")):
        unit = read(path) or ""
        if "DOCKER-USER" not in unit or not is_active(os.path.basename(path)):
            continue
        start = "\n".join(l for l in unit.splitlines() if l.startswith("ExecStart"))
        got, unk = parse_docker_user(start, os.path.basename(path).removesuffix(".service"))
        rules += [dict(x, file=path) for x in got]
        unknown += unk
    for fam, path in ((4, "/etc/ufw/after.rules"), (6, "/etc/ufw/after6.rules")):
        lines = "\n".join(l for l in (read(path) or "").splitlines() if not l.startswith("#"))
        got, unk = parse_docker_user(lines, "ufw after.rules")
        rules += [dict(x, fam=fam) for x in got]
        unknown += unk
    return rules, unknown


def docker_ports():
    """{(proto, host port, family): {...}}; None = Docker runs but does not answer."""
    if not is_active("docker"):             # do not wake it up through its socket
        return {}
    ids = run("docker", "ps", "-q")
    if ids is None:
        return None
    if not ids.split():
        return {}
    data = json.loads(run("docker", "inspect", *ids.split()) or "[]")
    nets = {n for c in data for n in c["NetworkSettings"].get("Networks", {})}
    v6 = {n["Name"] for n in json.loads(run("docker", "network", "inspect", *nets) or "[]")
          if n.get("EnableIPv6")} if nets else set()
    out = {}
    for c in data:
        has6 = bool(v6 & set(c["NetworkSettings"].get("Networks", {})))
        for inner, binds in (c["NetworkSettings"].get("Ports") or {}).items():
            cport, proto = inner.split("/")
            for b in binds or []:
                ip = b.get("HostIp") or "0.0.0.0"
                fam = 6 if ":" in ip else 4
                out[proto, int(b["HostPort"]), fam] = {
                    "name": c["Name"].lstrip("/"), "cport": int(cport), "ip": ip,
                    # without IPv6 in the container's network it goes through docker-proxy, so through the firewall
                    "nat": fam == 4 or has6}
    return out


# --- how to fix it -----------------------------------------------------------------

def fix_docker(proto, cport, ifaces, rules):
    """A command that blocks a Docker port; has to work in bash and in fish."""
    for r in rules:                 # an own unit with a list of ports: add the port there
        loop, path = r.get("loop", ""), r.get("file", "")
        if (re.fullmatch(r"for \w+ in [\d ]+;", loop) and re.fullmatch(r"[\w./@-]+", path) and r["proto"] == proto
                and all(any(x.get("loop") == loop and x.get("file") == path and iface_in(i, x["iface"])
                            for x in rules) for i in ifaces)):
            new = f"{loop[:-1].rstrip()} {cport};"
            return (f"sudo sed -i 's/{loop}/{new}/g' {path} && sudo systemctl daemon-reload"
                    f" && sudo systemctl restart {os.path.basename(path)}")
    if not all(re.fullmatch(r"[\w.-]+", i) for i in ifaces) or docker_uses_nftables():
        return ""
    name = f"block-docker-{cport}-{proto}-{'-'.join(ifaces)}.service"
    unit = ["[Unit]", f"Description=Block external access to Docker port {cport}/{proto}",
            "After=docker.service", "Requires=docker.service", "PartOf=docker.service",
            "[Service]", "Type=oneshot", "RemainAfterExit=yes"]
    for when, op in (("ExecStart", "-I"), ("ExecStop", "-D")):
        unit += [f"{when}=-{tool} {op} DOCKER-USER -i {i} -p {proto} --dport {cport} -j DROP"
                 for i in ifaces for tool in ("iptables", "ip6tables")]
    unit += ["[Install]", "WantedBy=docker.service"]
    lines = " ".join(f"'{u}'" for u in unit)
    return (f"printf '%s\\n' {lines} | sudo tee /etc/systemd/system/{name}"
            f" && sudo systemctl daemon-reload && sudo systemctl enable --now {name}")


def fix(it, fw, rules):
    """{"command": ..., "compose": ...}; an empty command = no safe advice."""
    code, param = it["reason"]["code"], it["reason"]["param"]
    if code == "docker_open":
        return {"command": fix_docker(it["proto"], it["cport"], param["ifaces"], rules),
                "compose": f"127.0.0.1:{it['port']}:{it['cport']}" + ("/udp" if it["proto"] == "udp" else "")}
    if code == "ufw_no_v6":
        return {"command": "sudo sed -i 's/^IPV6=.*/IPV6=yes/' /etc/default/ufw && sudo ufw reload", "compose": ""}
    if code in ("allowed", "default_allow", "fw_off"):
        return {"command": fw.block(it["proto"], it["port"], it["reason"]), "compose": ""}
    return {"command": "", "compose": ""}


# --- listening ports -----------------------------------------------------------------

def owner(extra):
    name = re.search(r'users:\(\("([^"]+)"', extra)
    cg = re.search(r"cgroup:(\S+)", extra)
    unit = ""
    if cg:
        unit = re.sub(r"\\x([0-9a-f]{2})", lambda m: chr(int(m.group(1), 16)), cg.group(1).split("/")[-1])
        unit = re.sub(r"\.(service|scope|slice)$", "", unit)
        unit = re.sub(r"^(dbus-:[\d.]+-|app-)", "", unit)
        unit = re.sub(r"(@[0-9a-f]*|-\d+|\(\d+\))$", "", unit)
    if name:
        n = name.group(1)
        # for an interpreter the unit says more than "python3"
        generic = re.match(r"(python|node|java|ruby|perl|php|bash|sh)[\d.]*$", n)
        return f"{n} ({unit})" if generic and unit else n
    return unit or "?"


def listeners():
    out = run("ss", "-tulnpeH")
    if out is None:
        fail("ss failed, is iproute2 installed?")
    for line in out.splitlines():
        w = line.split(None, 6)
        if len(w) < 6:
            continue
        addr, _, port = w[4].rpartition(":")
        if not port.isdigit():
            continue
        addr = addr.strip("[]").split("%")[0].strip("[]")
        extra = w[6] if len(w) > 6 else ""
        if addr == "*":
            fams, addr = (4, 6), None
        elif addr == "::":
            fams, addr = ((6,) if "v6only:1" in extra else (4, 6)), None
        elif addr == "0.0.0.0":
            fams, addr = (4,), None
        else:
            fams = (6,) if ":" in addr else (4,)
        for fam in fams:
            yield w[0], int(port), fam, addr, extra


def collect(live=False):
    ifaces, fw = external_ifaces(), firewall()
    docker, notes, warnings = docker_ports(), [], fw.warnings()
    if docker is None:
        notes.append(why("docker_silent"))
        docker = {}
    rules, unknown = docker_user_rules(live)
    if unknown:
        notes.append(why("unknown_rules", count=unknown))
    lo, hi = dynamic_range()
    seen, items = set(), []

    def judge(proto, port, fam, addr, extra):
        d = docker.get((proto, port, fam))
        via_docker = d is not None or "docker.service" in extra
        res = {"proto": proto, "port": port, "cport": d["cport"] if d else port, "owner": d["name"] if d else owner(extra),
               "ip": fam, "docker": via_docker, "temporary": lo <= port <= hi and not via_docker}
        ip = ipaddress.ip_address(addr) if addr else None
        if ip and ip.is_loopback:
            return dict(res, state="local", reason=why("loopback"), intended=True)
        # a port bound to the address of one interface can only be reached through it
        on = [i for i, a in ifaces.items() if addr in a] if ip and not ip.is_multicast else []
        on = on or list(ifaces)
        if not on:
            return dict(res, state="local", reason=why("no_network"), intended=True)
        verdicts, bare = [], []             # bare = interfaces where nothing blocks Docker
        for iface in on:
            if via_docker and (d is None or d["nat"]):
                hit = next((r for r in rules if r["fam"] in (None, fam) and iface_in(iface, r["iface"])
                            and r["proto"] in (None, proto) and port_in(res["cport"], r["ports"])), None)
                if hit:
                    verdicts.append((False, why("blocked", by=hit["source"]), True))
                else:
                    bare.append(iface)
            else:
                verdicts.append(fw.check(proto, port, fam, iface, addr))
        if bare:
            verdicts.append((True, why("docker_open", iface=", ".join(bare), ifaces=bare), False))
        # the worst interface decides: reachable and not intended > reachable > blocked
        reachable, reason, intended = max(verdicts, key=lambda v: (v[0], exposure(v[1], v[2])))
        return dict(res, state="network" if reachable else "blocked", reason=reason, intended=intended)

    for proto, port, fam, addr, extra in listeners():
        seen.add((proto, port, fam))
        items.append(judge(proto, port, fam, addr, extra))
    for (proto, port, fam), d in docker.items():    # with userland-proxy off they are not in ss
        if (proto, port, fam) not in seen:
            items.append(judge(proto, port, fam, None if d["ip"] in ("0.0.0.0", "::") else d["ip"], "docker.service"))

    # IPv4 and IPv6 and repeated sockets become one item, the worst result counts
    rank = {"local": 0, "blocked": 1, "network": 2}
    score = lambda it: (rank[it["state"]], exposure(it["reason"], it["intended"]))
    merged = {}
    for it in sorted(items, key=lambda x: (x["port"], x["proto"])):
        key = (it["proto"], it["port"], it["owner"])
        old = merged.get(key)
        if old is None or score(it) > score(old):
            merged[key] = dict(it, ip=[it["ip"]])
        elif score(it) == score(old) and it["ip"] not in old["ip"]:
            old["ip"].append(it["ip"])
    for it in merged.values():
        it["id"] = f"{it['proto']}|{'dyn' if it['temporary'] else it['port']}|{it['owner']}|{it['state']}"
        it["fix"] = fix(it, fw, rules) if it["state"] == "network" else {"command": "", "compose": ""}
    return {"firewall": fw.name, "protected": fw.on, "interfaces": ifaces, "ports": list(merged.values()),
            "warnings": warnings, "notes": notes}


# --- known items -----------------------------------------------------------------------

# {id: {"exposure": [level, source], "marked": time}}; "marked" is only there when the user did it,
# the rest was taken as normal at the first start

# Without a readable firewall every port looks open, which says nothing about the port itself
NO_RULES = ("fw_none", "fw_off", "fw_unreadable", "fw_unknown")


def load_known():
    saved = read(STATE)
    if saved is None:
        return None
    try:
        known = json.loads(saved)
        if isinstance(known, list):         # the first version saved only the ids
            return {i: {} for i in known}
        if all(isinstance(v, dict) for v in known.values()):
            return known
    except (ValueError, TypeError, AttributeError):
        pass
    print(f"portwatch: {STATE} is damaged, ignoring it", file=sys.stderr)
    return None


def update_known(change):
    """change(known) returns the new items or None = keep. Locked: two quick clicks run at the same time."""
    STATE.parent.mkdir(parents=True, exist_ok=True)
    with open(STATE.with_suffix(".lock"), "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        known = change(load_known())
        if known is not None:
            tmp = STATE.with_suffix(".tmp")
            tmp.write_text(json.dumps(known, indent=1, ensure_ascii=False, sort_keys=True))
            tmp.replace(STATE)


def entry(id, items, marked=False):
    e = {}
    # temporary ports of one program share an id, the most open one counts
    levels = [exposure(i["reason"], i["intended"]) for i in items
              if i["id"] == id and i["state"] == "network" and i["reason"]["code"] not in NO_RULES]
    if levels:
        e["exposure"] = list(max(levels))
    if marked:
        e["marked"] = datetime.datetime.now().isoformat(timespec="minutes")
    return e


def wider(now, saved):
    """Can more computers reach the port than when it became known?"""
    if now[0] or saved[0]:
        return now[0] > saved[0]
    try:
        return not ipaddress.ip_network(now[1], strict=False).subnet_of(ipaddress.ip_network(saved[1], strict=False))
    except (ValueError, TypeError):
        return now[1] != saved[1]


def rule_of(it):
    """Program + named firewall rule that lets it in, None = no such rule or unknown program"""
    reason = it["reason"]
    if it["state"] != "network" or it["owner"] == "?" or reason["code"] != "allowed" or not reason["param"].get("name"):
        return None
    return it["proto"], it["owner"], reason


def mark(items, known):
    for it in items:
        e = (known or {}).get(it["id"])
        it["exposure"] = list(exposure(it["reason"], it["intended"]))
        it["changed"] = bool(e and e.get("exposure") and it["state"] == "network" and it["reason"]["code"] not in NO_RULES
                             and wider(it["exposure"], e["exposure"]))
        it["known"] = e is not None and not it["changed"]
        it["marked"] = it["known"] and "marked" in e
    # KDE Connect opens another port of its range for every transfer: nothing new, if the same program
    # already has a known port open through the same named rule
    rules = [rule_of(it) for it in items if it["known"]]
    for it in items:
        e = (known or {}).get(it["id"])
        it["related"] = e is None and rule_of(it) is not None and rule_of(it) in rules
        it["new"] = known is not None and e is None and not it["related"] and it["state"] != "local"
        # every system has the built-in ufw rules (DHCP, mDNS); such ports come and go by themselves
        fresh = it["new"] and it["reason"]["code"] not in ("ufw_base", "fw_unreadable", "fw_unknown")
        it["attention"] = it["state"] == "network" and not it["known"] and (it["changed"] or fresh or not it["intended"])


def baseline(items, denials):
    """First start: everything that needs no attention now, and the denials so far."""
    mark(items, None)
    ids = [i["id"] for i in items if not i["attention"]] + [d["id"] for d in (denials or {}).get("new", [])]
    return {i: entry(i, items) for i in ids}


def complete(known, items):
    """Adds what the first version did not save or what was not known without a firewall; None = nothing to add"""
    added = {}
    for it in items:
        e = known.get(it["id"])
        if e is not None and "exposure" not in e and it["id"] not in added:
            more = entry(it["id"], items)
            if more:
                added[it["id"]] = {**e, **more}
    return {**known, **added} if added else None


def marked_items(known, items):
    """What the user marked as known, also when it is not there now. Reported ones are left out."""
    now, out = {i["id"]: i for i in items}, []
    for id, e in (known or {}).items():
        if "marked" not in e or any(i["id"] == id and i["changed"] for i in items):
            continue
        res = {"id": id, "marked": e["marked"], "present": id in now}
        if id.startswith("apparmor|"):
            _, profile, operation, target = (id.split("|", 3) + ["", "", ""])[:4]
            res.update(kind="apparmor", profile=profile, operation=operation, target=target)
        else:
            proto, port, rest = (id.split("|", 2) + ["", ""])[:3]
            res.update(kind="port", proto=proto, port=port, owner=rest.rpartition("|")[0],
                       reason=now[id]["reason"] if id in now else None)
        out.append(res)
    return sorted(out, key=lambda m: m["marked"], reverse=True)


# --- AppArmor ----------------------------------------------------------------------------

def apparmor(known):
    """Denials of the last days, None = AppArmor is not in use"""
    if (read("/sys/module/apparmor/parameters/enabled") or "").strip() != "Y":
        return None
    out = run("journalctl", "_TRANSPORT=kernel", "--since", f"-{DAYS}d", "-o", "short-iso",
              "--no-pager", "-q", "--grep", 'apparmor="DENIED"')
    ignore = []
    for line in (read(IGNORE) or "").splitlines():
        if line and not line.startswith("#"):
            try:
                ignore.append(re.compile(line))
            except re.error:
                print(f"portwatch: bad expression in {IGNORE}: {line}", file=sys.stderr)

    def field(k, line):
        m = re.search(rf'\b{k}=(?:"([^"]*)"|(\S+))', line)
        return "" if not m else m.group(1) if m.group(1) is not None else m.group(2)

    count, groups = 0, {}
    for line in (out or "").splitlines():       # None = no record
        target = field("name", line) or field("capname", line)      # "capable" has it in capname
        target = re.sub(r"^/proc/\d+/", "/proc/*/", target)
        key = "|".join((field("profile", line), field("operation", line), target))
        if f"apparmor|{key}" in (known or ()) or any(r.search(key) for r in ignore):
            count += 1
            continue
        g = groups.setdefault(key, {"id": f"apparmor|{key}", "profile": field("profile", line),
                                    "operation": field("operation", line), "target": target,
                                    "program": field("comm", line), "count": 0})
        g["count"] += 1
        g["last"] = line.split()[0][:16].replace("T", " ")
    return {"days": DAYS, "known": count, "new": sorted(groups.values(), key=lambda g: -g["count"])}


# --- output --------------------------------------------------------------------------------

def show(d, has_known):
    tty = sys.stdout.isatty() and not os.environ.get("NO_COLOR")
    c = (lambda code, s: f"\033[{code}m{s}\033[0m") if tty else (lambda code, s: s)
    bad = c("1;33", " ! ")

    def section(title, state):
        rows = {}
        for it in d["ports"]:
            if it["state"] == state:
                label = "CHANGED" if it["changed"] else "NEW" if it["new"] else "marked as known" if it["marked"] else ""
                k = (it["proto"], it["owner"], text(it["reason"]), it["attention"], label, it["temporary"])
                rows.setdefault(k, []).append(it["port"])
        print(c("1", title))
        if not rows:
            print("    none")
        for (proto, who, reason, attention, label, temporary), ports in sorted(rows.items(), key=lambda r: not r[0][3]):
            p = f"{len(ports)}x temporary" if temporary and len(ports) > 1 else ", ".join(map(str, ports))
            sign = bad if attention else c("32", " ok") if state == "network" else "   "
            print(f"{sign} {proto} {p:<14} {who:<22} {c('2', reason)}{c('1;36', '  ' + label) if label else ''}")
        print()

    section(f"REACHABLE FROM THE NETWORK ({', '.join(d['interfaces']) or 'no network'})", "network")
    section("BLOCKED", "blocked")
    section("THIS COMPUTER ONLY", "local")
    aa = d["apparmor"]
    if aa:
        print(c("1", f"APPARMOR, {aa['days']} days"))
        print(f"    {sum(g['count'] for g in aa['new'])} new denials, {aa['known']} known")
        for g in aa["new"][:10]:
            print(f"{bad} {g['count']}x {g['profile']}: {g['operation']} {g['target']}  {c('2', g['last'])}")
        if len(aa["new"]) > 10:
            print(f"    … and {len(aa['new']) - 10} more")
    if d["marked"]:
        print(c("1", "\nMARKED AS KNOWN") + c("2", "  (portwatch --forget ID reports it again)"))
        for m in d["marked"]:
            print(f"    '{m['id']}'  {c('2', m['marked'][:10] + ('' if m['present'] or m['kind'] == 'apparmor' else ', not there now'))}")
    for w in d["warnings"]:
        print(f"\n{bad} {c('1;33', text(w))}" + (f"\n    {w['fix']}" if w["fix"] else ""))
    for n in d["notes"]:
        print(f"\n    {text(n)}")
    if not has_known:
        print(c("2", "\nWhen this looks right: portwatch --save (then only changes are reported)"))


def main():
    ap = argparse.ArgumentParser(prog="portwatch", description="Which ports of this computer can be reached from the network, and why.")
    ap.add_argument("--json", action="store_true", help="machine-readable output")
    ap.add_argument("--init", action="store_true", help="if nothing is saved yet, save what needs no attention")
    ap.add_argument("--save", action="store_true", help="add the whole current state to the known items")
    ap.add_argument("--known", action="append", metavar="ID", help="add one item to the known ones")
    ap.add_argument("--forget", action="append", metavar="ID", help="report the item again")
    ap.add_argument("--live", action="store_true", help="read the rules of Docker from the kernel through sudo")
    a = ap.parse_args()

    if a.forget:
        def forget(known):
            if known is None or not set(a.forget) <= set(known):
                fail("there is no such id among the known items")
            return {i: e for i, e in known.items() if i not in a.forget}
        update_known(forget)
        return 0

    d = collect(a.live)
    items = d["ports"]
    if a.save:
        def save(known):
            mark(items, known)
            return {**(known or {}), **{i["id"]: entry(i["id"], items, marked=i["attention"]) for i in items if not i["known"]}}
        update_known(save)
        print(f"Saved: {STATE}")
        for it in items:
            if it["state"] == "network" and not it["intended"]:
                print(f" ! This includes an unprotected port: {it['proto']} {it['port']} ({it['owner']})")
        return 0
    if a.known:
        def add(known):
            denials = apparmor(known)
            wrong = set(a.known) - {i["id"] for i in items} - {g["id"] for g in (denials or {}).get("new", [])}
            if wrong - set(known or ()):        # a second click on the same item is fine
                fail(f"unknown id: {', '.join(sorted(wrong))}")
            return {**(baseline(items, None) if known is None else known),
                    **{i: entry(i, items, marked=True) for i in a.known if i not in wrong}}
        update_known(add)
        return 0
    known = load_known()
    if a.init:
        # Without readable rules nobody knows what is normal, so nothing is saved
        if known is None and not STATE.exists() and not d["warnings"]:
            denials = apparmor(None)
            update_known(lambda now: baseline(items, denials) if now is None else None)
            known = load_known()
        elif known is not None and complete(known, items):
            update_known(lambda now: complete(now or {}, items))
            known = load_known()

    mark(items, known)
    d["apparmor"] = apparmor(known)
    d["marked"] = marked_items(known, items)
    attention = any(i["attention"] for i in items) or bool((d["apparmor"] or {}).get("new")) or bool(d["warnings"])
    d["state"] = "critical" if not d["protected"] else "warning" if attention else "ok"
    if a.json:
        print(json.dumps(d, ensure_ascii=False, indent=1))
    else:
        show(d, known is not None)
    return 1 if attention else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
    except BrokenPipeError:
        sys.exit(0)
