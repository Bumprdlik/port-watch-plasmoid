#!/usr/bin/env python3
"""Rules of other systems, without touching this one: python3 tests/test_portwatch.py"""
import importlib.util, json, os, pathlib, sys, tempfile, threading, unittest
from unittest import mock
sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("portwatch", os.path.join(os.path.dirname(__file__), "../package/contents/code/portwatch.py"))
pw = importlib.util.module_from_spec(spec); spec.loader.exec_module(pw)

ZONES = """docker (active)
  target: ACCEPT
  interfaces: docker0
  services: 
  ports: 
  rich rules: 

home (active)
  target: default
  interfaces: 
  sources: 192.168.1.0/24
  services: samba-client
  ports: 9090/tcp
  rich rules: 

public (default, active)
  target: default
  ingress-priority: 0
  interfaces: enp1s0
  sources: 
  services: dhcpv6-client ssh
  ports: 8000-8010/tcp 5000/udp
  forward: yes
  rich rules: 
	rule port port="8005" protocol="tcp" reject
	rule family="ipv4" source address="10.0.0.0/8" port port="5432" protocol="tcp" accept
	rule family="ipv4" source address="10.9.9.9" reject

trusted
  target: ACCEPT
  interfaces: tun0
"""
SSH = '<service><port protocol="tcp" port="22"/></service>'
DHCP = '<service><port protocol="udp" port="546"/></service>'
FILES = {"/usr/lib/firewalld/services/ssh.xml": SSH, "/usr/lib/firewalld/services/dhcpv6-client.xml": DHCP,
         "/usr/lib/firewalld/services/samba-client.xml": '<service><port protocol="udp" port="137"/></service>'}
SS = """tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:* ino:1 sk:1 cgroup:/system.slice/sshd.service <->
tcp LISTEN 0 128 *:5432 *:* ino:2 sk:2 cgroup:/system.slice/postgresql.service v6only:0 <->
tcp LISTEN 0 128 127.0.0.1:631 0.0.0.0:* ino:3 sk:3 cgroup:/system.slice/cups.service <->
"""


class Firewalld(unittest.TestCase):
    def setUp(self):
        out = {"--list-all-zones": ZONES, "--get-default-zone": "public\n"}
        for p in (mock.patch.object(pw, "run", lambda *c, **k: out.get(c[1])), mock.patch.object(pw, "read", FILES.get)):
            p.start(); self.addCleanup(p.stop)
        self.fw = pw.Firewalld()

    def verdict(self, port, proto="tcp", fam=4, iface="enp1s0"):
        reachable, reason, _ = self.fw.check(proto, port, fam, iface, None)
        return reachable, pw.text(reason)

    def test_rules(self):
        self.assertEqual(self.verdict(22), (True, "allowed in firewalld (ssh)"))
        self.assertEqual(self.verdict(8001), (True, "allowed in firewalld"))
        self.assertEqual(self.verdict(8005), (False, "denied in firewalld"))
        self.assertEqual(self.verdict(8001, "udp"), (False, "blocked by firewalld"))
        self.assertEqual(self.verdict(5432), (True, "allowed in firewalld, only from 10.0.0.0/8"))
        self.assertEqual(self.verdict(5432, fam=6), (False, "blocked by firewalld"))
        self.assertEqual(self.verdict(9090), (True, "allowed in firewalld, only from 192.168.1.0/24"))
        self.assertEqual(self.verdict(3000), (False, "blocked by firewalld"))
        self.assertEqual(self.verdict(3000, iface="tun0"), (True, "firewalld lets everything in by default"))
        self.assertEqual(self.verdict(22, iface="wlan0"), (True, "allowed in firewalld (ssh)"), "default zone")

    def test_block_is_understood(self):
        _, reason, _ = self.fw.check("tcp", 22, 4, "enp1s0", None)
        rule = self.fw.block("tcp", 22, reason).split("'")[1]
        self.fw.zones["public"]["rich rules"].append(rule)
        self.assertEqual(self.verdict(22), (False, "denied in firewalld"))


class Systems(unittest.TestCase):
    def collect(self, active, files=None, exists=(), which=None, ip=None):
        files = files or {}
        ip = ip or '[{"ifname":"enp1s0","operstate":"UP","addr_info":[{"local":"192.168.1.5"}]}]'
        def run(*c, **k):
            if c[0] == "systemctl": return "active" if c[-1] in active else "inactive"
            return {"ss": SS, "ip": ip}.get(c[0], ZONES if "--list-all-zones" in c else None)
        with mock.patch.object(pw, "run", run), mock.patch.object(pw, "read", files.get), \
             mock.patch.object(pw.os.path, "exists", lambda p: p in exists), mock.patch.object(pw.shutil, "which", lambda n: which == n), \
             mock.patch.object(pw.glob, "glob", lambda p: []):
            d = pw.collect()
        pw.mark(d["ports"], None)
        return d, {i["port"]: (i["state"], i["attention"]) for i in d["ports"]}

    UFW = {"/etc/ufw/ufw.conf": "ENABLED=yes", "/etc/default/ufw": 'IPV6=yes\nDEFAULT_INPUT_POLICY="DROP"'}

    def test_ubuntu_rules_only_for_root(self):
        d, p = self.collect(["ufw"], self.UFW, exists=("/etc/ufw/user.rules", "/etc/ufw/before.rules"))
        self.assertEqual(p[22], ("network", False)); self.assertEqual(p[631], ("local", False))
        self.assertEqual([w["code"] for w in d["warnings"]], ["fw_unreadable"]); self.assertIn("chmod", d["warnings"][0]["fix"])

    def test_ufw(self):
        rules = "### tuple ### allow tcp 22 0.0.0.0/0 any 0.0.0.0/0 in"
        d, p = self.collect(["ufw"], {**self.UFW, "/etc/ufw/user.rules": rules}, exists=("/etc/ufw/user.rules",))
        self.assertEqual((p[22], p[5432], d["warnings"]), (("network", False), ("blocked", False), []))

    def test_no_firewall(self):
        d, p = self.collect([])
        self.assertEqual((d["protected"], p[22], p[631]), (False, ("network", True), ("local", False)))
        self.assertEqual(d["warnings"][0]["code"], "fw_none")

    def test_firewall_off(self):
        d, _ = self.collect([], which="firewall-cmd")
        self.assertEqual((d["firewall"], d["protected"]), ("firewalld", False)); self.assertIn("firewalld", d["warnings"][0]["fix"])

    def test_nftables(self):
        d, p = self.collect(["nftables"])
        self.assertEqual((d["protected"], p[22], d["warnings"][0]["code"]), (True, ("network", False), "fw_unknown"))

    def test_firewalld(self):
        d, p = self.collect(["firewalld"], FILES)
        self.assertEqual((d["firewall"], p[22], p[5432]), ("firewalld", ("network", False), ("network", False)))

    def test_bridges(self):
        link = lambda n, **k: {"ifname": n, "operstate": "UP", "addr_info": [{"local": "10.0.0.1"}], "linkinfo": {"info_kind": "bridge"}, **k}
        ip = pw.json.dumps([link("br0"), link("br-4d9008d56259"), link("docker0"), link("virbr0"), link("enp1s0", master="br0")])
        d, _ = self.collect([], ip=ip)
        self.assertEqual(list(d["interfaces"]), ["br0"])


class DockerUser(unittest.TestCase):
    def test_loops_wildcards_and_unknown(self):
        t = "ExecStart=/bin/sh -c 'for i in enp6s0 ppp+; do for t in iptables ip6tables; do for p in 80 443; do $t -I DOCKER-USER -i $i -p tcp --dport $p -j DROP; done; done; done'"
        rules, unknown = pw.parse_docker_user(t, "x")
        self.assertEqual((len(rules), unknown), (8, 0)); self.assertTrue(any(pw.iface_in("ppp1", r["iface"]) for r in rules))
        self.assertEqual(pw.parse_docker_user("-I DOCKER-USER ! -s 10.0.0.0/8 -j DROP", "x"), ([], 1))

    def test_fix_is_understood(self):
        cmd = pw.fix_docker("tcp", 8080, ["enp1s0", "ppp0"], [])
        rules, unknown = pw.parse_docker_user("\n".join(l for l in cmd.split("'") if l.startswith("ExecStart")), "x")
        self.assertEqual((len(rules), unknown), (4, 0)); self.assertEqual(pw.fix_docker("tcp", 1, ["a';x"], []), "")


class Known(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(); self.addCleanup(tmp.cleanup)
        p = mock.patch.object(pw, "STATE", pathlib.Path(tmp.name) / "known.json"); p.start(); self.addCleanup(p.stop)

    def port(self, code="allowed", intended=True, port=22, state="network", temporary=False, **param):
        return {"id": f"tcp|{'dyn' if temporary else port}|x|{state}", "proto": "tcp", "port": port, "owner": "x", "state": state,
                "temporary": temporary, "intended": intended, "reason": pw.why(code, **param)}

    def after(self, before, now, marked=True):
        """Port became known as `before`; how is it reported as `now`?"""
        known = {before["id"]: pw.entry(before["id"], [before], marked)}
        pw.mark([now], known)
        return now["attention"], now["changed"], len(pw.marked_items(known, [now]))

    def test_reported_again_when_more_open(self):
        lan, open_, docker = dict(src="192.168.1.0/24"), {}, dict(code="docker_open", intended=False, iface="eth0")
        P = self.port
        self.assertEqual(self.after(P(**lan), P(**lan)), (False, False, 1))
        self.assertEqual(self.after(P(**lan), P()), (True, True, 0))
        self.assertEqual(self.after(P(**lan), P(src="10.0.0.0/8")), (True, True, 0))
        self.assertEqual(self.after(P(**lan), P(src="192.168.1.7")), (False, False, 1), "narrower")
        self.assertEqual(self.after(P(), P(**docker)), (True, True, 0))
        self.assertEqual(self.after(P(**docker), P()), (False, False, 1), "better")
        self.assertEqual(self.after(P(), P("fw_off", False, fw="ufw")), (False, False, 1), "one warning for all")

    def test_not_marked_by_the_user(self):
        self.assertEqual(self.after(self.port(), self.port(), marked=False), (False, False, 0))

    def test_temporary_ports_share_an_id(self):
        a, b = self.port(port=40000, temporary=True), self.port(port=40001, temporary=True, src="10.0.0.0/8")
        known = {a["id"]: pw.entry(a["id"], [b, a], True)}
        pw.mark([a, b], known)
        self.assertEqual((a["attention"], b["attention"]), (False, False))

    def test_another_port_of_the_same_rule(self):
        def second(known_port=True, **change):
            main = self.port(port=1716, fw="ufw", name="KDE Connect")
            param = {"fw": "ufw", "name": "KDE Connect", **change.pop("param", {})}
            other = {**self.port(port=1739, **{k: v for k, v in param.items() if v}), **change}
            known = {main["id"]: pw.entry(main["id"], [main])} if known_port else {}
            pw.mark([other, main], known)
            return other["attention"]
        self.assertFalse(second())
        self.assertTrue(second(known_port=False), "the first port is not known")
        self.assertTrue(second(owner="nc"), "another program")
        self.assertTrue(second(proto="udp"))
        self.assertTrue(second(param={"name": "Other"}), "another rule")
        self.assertTrue(second(param={"name": None}), "rule without a name")
        self.assertTrue(second(param={"src": "10.0.0.0/8"}))
        self.assertTrue(second(reason=pw.why("default_allow", fw="ufw"), intended=False), "outside of the rule")
        ports = [{**self.port(port=p, fw="ufw", name="KDE Connect"), "owner": "?"} for p in (1716, 1739)]
        pw.mark(ports, {ports[0]["id"]: {}})
        self.assertTrue(ports[1]["attention"], "unknown program")

    def test_marked_but_gone(self):
        known = {"tcp|80|a|b|network": {"marked": "2026-12-30T12:00"}, "apparmor|p|open|/x|y": {"marked": "2026-12-30T13:00"}, "udp|1|z|local": {}}
        denial, port = pw.marked_items(known, [])
        self.assertEqual((denial["kind"], denial["profile"], denial["operation"], denial["target"]), ("apparmor", "p", "open", "/x|y"))
        self.assertEqual((port["port"], port["owner"], port["present"], port["reason"]), ("80", "a|b", False, None))

    def test_first_version_of_the_file(self):
        p = self.port()
        pw.STATE.write_text(json.dumps([p["id"], "tcp|1|gone|network"]))
        known = pw.load_known()
        self.assertEqual(self.after(p, p, marked=False)[0], False)
        self.assertEqual(pw.complete(known, [p]), {p["id"]: {"exposure": [1, ""]}, "tcp|1|gone|network": {}})
        self.assertIsNone(pw.complete(pw.complete(known, [p]), [p]))
        for bad in ("5", "{", '{"a": 1}'):
            pw.STATE.write_text(bad)
            with mock.patch("sys.stderr"): self.assertIsNone(pw.load_known())

    def test_quick_clicks(self):
        def click(n): pw.update_known(lambda known: {**(known or {}), str(n): {}})
        threads = [threading.Thread(target=click, args=(n,)) for n in range(30)]
        for t in threads: t.start()
        for t in threads: t.join()
        self.assertEqual(len(pw.load_known()), 30)


if __name__ == "__main__":
    unittest.main()
