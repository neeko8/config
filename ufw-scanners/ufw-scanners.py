#!/usr/bin/python3 -I
"""UFW scanner source list manager. Python 3.9+, dual-stack UFW."""
import argparse
import fcntl
import ipaddress as ip
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time

NAME = "ufw-scanners"
BIN = Path("/usr/local/sbin") / NAME
STATE = Path("/var/lib") / NAME
UFW = Path("/etc/ufw")
UNITS = Path("/etc/systemd/system")
BASE = "https://raw.githubusercontent.com/OpenFilters/internet-scanners/main/"
SOURCES = {
    "Censys": "https://docs.censys.com/docs/opt-out-of-data-collection.md",
    "ONYPHE": "https://www.onyphe.com/ip-ranges.txt",
    "Shodan": BASE + "shodan.nft",
    "FOFA": BASE + "fofa.nft",
    "ZoomEye": BASE + "zoomeye.nft",
}
MINIMUM = {"Censys": (8, 1), "ONYPHE": (2, 1), "Shodan": (20, 4),
           "FOFA": (60, 0), "ZoomEye": (3, 0)}
SERVICE = """[Unit]
Description=Refresh UFW scanner source ranges
After=network-online.target ufw.service
Wants=network-online.target
[Service]
Type=oneshot
ExecStart=/usr/local/sbin/ufw-scanners update
TimeoutStartSec=6min
UMask=0077
NoNewPrivileges=true
PrivateTmp=true
ProtectHome=true
ProtectSystem=full
ReadWritePaths=/etc/ufw
"""
TIMER = """[Unit]
Description=Daily UFW scanner source refresh
[Timer]
OnCalendar=*-*-* 03:30:00 Asia/Shanghai
RandomizedDelaySec=20min
Persistent=true
[Install]
WantedBy=timers.target
"""


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def run(*cmd, data=None):
    r = subprocess.run(cmd, input=data, text=True, capture_output=True, timeout=35)
    require(r.returncode == 0, f"{cmd[0]}: {r.stderr.strip()[:250] or r.returncode}")
    return r.stdout


def write(path, text, mode=0o600):
    require(not path.is_symlink(), f"Unexpected symlink: {path}")
    fd, tmp = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd, "w") as f:
            f.write(text)
            os.fchmod(f.fileno(), mode)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def fetch(url):
    # No shell, no remote code, no curlrc, no HTTP downgrade.
    return run("curl", "-q", "--proto", "=https", "--proto-redir", "=https",
               "--location", "--max-redirs", "3", "--max-filesize", "1048576",
               "--connect-timeout", "6", "--max-time", "14", "--retry", "1",
               "--fail", "--silent", "--show-error", url)


def parse(name, text):
    if name == "Censys":
        blocks = [b for b in re.findall(r"(?ms)^```[^\n]*\n(.*?)^```", text)
                  if re.search(r"(?m)^AS\d+", b)]
        require(len(blocks) == 1, "Censys format changed")
        items = [l.strip() for l in blocks[0].splitlines()
                 if l.strip() and not re.fullmatch(r"AS\d+", l.strip())]
    elif name == "ONYPHE":
        items = [l.split("#")[0].strip() for l in text.splitlines()]
        items = [l for l in items if l]
    else:
        cleaned = re.sub(r"(?m)#.*$", "", text)
        items = []
        pattern = r"define\s+" + name.lower() + r"_v([46])\s*=\s*\{([^{}]*)\}"
        for family, body in re.findall(pattern, cleaned):
            for word in body.strip().rstrip(",").split(","):
                word = word.strip()
                require(word and (":" in word) == (family == "6"), name + " invalid family")
                items.append(word)
        require(not re.sub(pattern, "", cleaned).strip(), name + " format changed")
    nets = set()
    for value in items:
        require(re.fullmatch(r"[0-9a-fA-F:.]+(?:/\d{1,3})?", value), name + " invalid CIDR")
        n = ip.ip_network(value, strict=True)
        require(n.is_global and not n.is_multicast and not n.is_reserved and
                n.network_address.is_global and n.broadcast_address.is_global,
                name + " non-public network")
        narrow = n.prefixlen >= (24 if n.version == 4 else 64)
        require(narrow or (name == "ONYPHE" and str(n) == "2a14:f100::/29"),
                name + " unexpected wide range")
        nets.add(n)
    for v, minimum in zip((4, 6), MINIMUM[name]):
        group = [n for n in nets if n.version == v]
        require(minimum <= len(group) <= 2000, name + " size outside safe bounds")
        if v == 4:
            require(sum(n.num_addresses for n in group) <= 16384, name + " IPv4 size limit")
    return nets


def fetch_all():
    rows = {4: [], 6: []}
    for name, url in SOURCES.items():
        try:
            nets = parse(name, fetch(url))
        except Exception as e:
            raise RuntimeError(f"{name}: {e}") from e
        for v in rows:
            rows[v].extend((name, n) for n in sorted(x for x in nets if x.version == v))
    return rows


def guard(rows, old, approve=False):
    for v in rows:
        for g in SOURCES:
            before = {n for k, n in old[v] if k == g}
            after = {n for k, n in rows[v] if k == g}
            if before and not approve:
                require(after and len(before ^ after) <= max(6, len(before) * 0.65),
                        f"{g} IPv{v}: unusual list change, review before --accept-change")
                require(sum(n.num_addresses for n in after) <=
                        3 * sum(n.num_addresses for n in before),
                        f"{g} IPv{v}: unusual coverage increase")
    protected = set()
    for row in run("ss", "-Htn", "state", "established").splitlines():
        addr = row.split()[3].rsplit(":", 1)[0].strip("[]").split("%")[0]
        a = ip.ip_address(addr)
        protected.add(getattr(a, "ipv4_mapped", None) or a)
    # A local safeguard for management networks not currently connected.
    keep = UFW / "ufw-scanners.protect"
    if keep.exists():
        for line in keep.read_text().splitlines():
            word = line.split("#", 1)[0].strip()
            if word:
                net = ip.ip_network(word)
                require(not any(net.overlaps(n) for _, n in rows[net.version]),
                        "List overlaps a protected network. No update.")
    for a in protected:
        require(not any(a in n for _, n in rows[a.version]),
                "List overlaps a connected peer. No update.")
    for v in rows:
        print(f"IPv{v}: {len(rows[v])} | " +
              " ".join(f"{g}={sum(k == g for k, _ in rows[v])}" for g in SOURCES))


class Family:
    def __init__(self, v):
        self.v = v
        s = "" if v == 4 else "6"
        self.tool = "ip" + s + "tables"
        self.path = UFW / ("before" + s + ".rules")
        self.parent = "ufw" + s + "-before-input"
        self.chain = "ufw" + s + "-scan-deny"
        self.jump = f"-A {self.parent} -j {self.chain}"
        self.decl = f":{self.chain} - [0:0]"
        self.original = self.path.read_text()
        self.mode = self.path.stat().st_mode & 0o777
        require(not self.path.is_symlink(), "UFW rule symlink unsupported")
        self.anchor = f"-A {self.parent} -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT"
        block = r"(?m)^# BEGIN scanner ingress(?: [0-9-]+)?\n([\s\S]*?)^# END scanner ingress\n"
        chunks = re.findall(block, self.original)
        self.base = self.original
        self.old = []
        if chunks:
            require(len(chunks) == 1 and self.original.count(self.decl) == 1,
                    "Invalid managed section")
            lines = chunks[0].splitlines()
            require(lines[0] == self.jump, "Unexpected managed jump")
            self.old = self.decode(lines[1:])
            require(self.old, "Empty managed section")
            self.base = re.sub(block, "", self.original).replace(self.decl + "\n", "")
        require(self.chain not in self.base and "BEGIN scanner ingress" not in self.base,
                "Conflicting UFW file content")
        require(self.base.count(self.anchor) == 1, "Unsupported UFW before-input layout")
        self.live = self.inspect()

    def decode(self, lines):
        result = []
        for line in lines:
            m = re.fullmatch(r'-A ' + self.chain +
                             r' -s (\S+) -m comment --comment "?scanner:(\w+)"? -j DROP', line)
            require(m and m[2] in SOURCES, "Unrecognized rule in " + self.chain)
            net = ip.ip_network(m[1])
            require(net.version == self.v, "Wrong IP family")
            result.append((m[2], net))
        return result

    def inspect(self):
        table = run(self.tool, "-w", "5", "-S").splitlines()
        parent = [x for x in table if x.startswith("-A " + self.parent + " ")]
        root = [x for x in table if x.startswith("-A INPUT ")]
        step = f"-A INPUT -j {self.parent}"
        require(step in root and self.anchor in parent, "Activate dual-stack UFW first")
        linked = self.jump in parent
        early = [x for x in root if x.endswith(" -j " + self.chain)]
        require(len(early) <= 1 and parent.count(self.jump) <= 1, "Duplicate jumps")
        if linked:
            require(parent.index(self.jump) == parent.index(self.anchor) + 1,
                    "Managed jump moved")
        if early:
            require(early[0] in ("-A INPUT -j " + self.chain,
                    "-A INPUT -m conntrack --ctstate NEW -j " + self.chain),
                    "Unexpected scanner hook")
        need = False
        for line in root[:root.index(step)]:
            if line in early:
                break
            if line not in ("-A INPUT -j " + self.parent.replace("before-input", "before-logging-input"),
                            "-A INPUT -m state --state RELATED,ESTABLISHED -j ACCEPT",
                            "-A INPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT",
                            "-A INPUT -i lo -j ACCEPT"):
                need = True
        require(not (need and early), "Existing early hook is bypassed")
        exists = "-N " + self.chain in table
        require(self.old or not exists, "Chain name already in use")
        rules = [x for x in table if x.startswith("-A " + self.chain + " ")]
        return (exists, self.decode(rules), linked, early, need, parent.index(self.anchor)+2)

    def lines(self, rows):
        return [f'-A {self.chain} -s {n} -m comment --comment "scanner:{g}" -j DROP'
                for g, n in rows]

    def file(self, rows):
        if not rows:
            return self.base
        last = ":" + self.parent + " - [0:0]"
        require(self.base.count(last) == 1, "Unexpected UFW chain declarations")
        block = "\n".join(["# BEGIN scanner ingress", self.jump, *self.lines(rows),
                           "# END scanner ingress"])
        return self.base.replace(last, last + "\n" + self.decl).replace(
            self.anchor, self.anchor + "\n" + block)

    def plan(self, rows):
        exists, current, linked, early, need, pos = self.live
        front = early or ([f"-A INPUT -m conntrack --ctstate NEW -j {self.chain}"] if need else [])
        target = (bool(rows), rows, bool(rows), front if rows else [])
        def change(a, b):
            present, prev, hook, first = a
            wanted, new, jump, head = b
            out = []
            if present and not wanted:
                out += [line.replace("-A ", "-D ", 1) for line in first]
                if hook:
                    out.append(self.jump.replace("-A ", "-D ", 1))
                out.extend(["-F " + self.chain, "-X " + self.chain])
            elif wanted:
                if not present:
                    out.append("-N " + self.chain)
                if prev != new:
                    out += ["-F " + self.chain, *self.lines(new)]
                if hook != jump:
                    out.append(f"-I {self.parent} {pos} -j {self.chain}" if jump else
                               self.jump.replace("-A ", "-D ", 1))
                if head != first:
                    out += [x.replace("-A ", "-D ", 1) for x in first]
                    out += [x.replace("-A INPUT ", "-I INPUT 1 ", 1) for x in head]
            return "*filter\n" + "\n".join(out) + "\nCOMMIT\n" if out else ""
        return change(self.live[:4], target), change(target, self.live[:4])

    def restore(self, body, test=False):
        if body:
            run(self.tool+"-restore", "--wait", "5", "--noflush",
                *(["--test"] if test else []), data=body)

    def verify(self, rows):
        saved = Family(self.v)
        exists, current, linked, _, need, _ = saved.live
        require(saved.old == rows == current and exists == linked == bool(rows)
                and (not rows or not need), f"IPv{self.v} verification failed")


def snapshot(rows):
    return "".join(f"{g} {n}\n" for v in (4, 6) for g, n in rows[v])


def previous():
    path = STATE / "previous.txt"
    require(path.is_file() and path.stat().st_size, "No previous non-empty snapshot")
    rows = {4: [], 6: []}
    for line in path.read_text().splitlines():
        group, cidr = line.split()
        net = ip.ip_network(cidr)
        require(group in SOURCES and net.is_global, "Invalid saved snapshot")
        rows[net.version].append((group, net))
    require(all(rows.values()), "Incomplete saved snapshot")
    return rows


def apply(families, rows, check=False):
    files, plans = {}, {}
    for f in families:
        files[f] = f.file(rows[f.v])
        plans[f] = f.plan(rows[f.v])
        f.restore(files[f], test=True)
        f.restore(plans[f][0], test=True)
    changed = [f for f in families if plans[f][0] or files[f] != f.original]
    if check or not changed:
        print("Ready to apply" if changed else "Already current")
        return
    old = {f.v: f.old for f in families}
    saved = snapshot(old)
    if not (STATE / "initial").exists():
        p = STATE / "initial"
        p.mkdir(mode=0o700)
        for f in families:
            write(p / f.path.name, f.original)
    rollback = []
    try:
        for f in changed:
            require(f.original == f.path.read_text() and f.live == f.inspect(),
                    "Firewall changed concurrently")
            if files[f] != f.original:
                write(f.path, files[f], f.mode)
                rollback.append((write, (f.path, f.original, f.mode)))
            forward, undo = plans[f]
            if forward:
                f.restore(forward)
                rollback.append((f.restore, (undo,)))
        for f in families:
            f.verify(rows[f.v])
        if saved and saved != snapshot(rows):
            write(STATE / "previous.txt", saved)
    except BaseException:
        for operation, args in reversed(rollback):
            try:
                operation(*args)
            except Exception as e:
                print(f"ROLLBACK ERROR: {e}", file=sys.stderr)
        raise
    print("Updated and verified both families")


def timer_paths():
    service = UNITS / (NAME + ".service")
    timer = UNITS / (NAME + ".timer")
    require(not BIN.exists() or "UFW scanner source list manager" in BIN.read_text(),
            "Unrelated binary at installation path")
    for path, unit in [(service, SERVICE), (timer, TIMER)]:
        require(not path.exists() or path.read_text() == unit, f"Conflicting unit: {path}")
    return service, timer


def timer_setup():
    service, timer = timer_paths()
    src = Path(__file__).read_text()
    BIN.parent.mkdir(exist_ok=True, parents=True)
    write(BIN, src, 0o755)
    write(service, SERVICE, 0o644)
    write(timer, TIMER, 0o644)
    run("systemctl", "daemon-reload")
    run("systemctl", "enable", "--now", timer.name)
    run("systemctl", "is-active", timer.name)
    print("Timer active: daily 03:30–03:50 Asia/Shanghai")


def ensure_packages():
    needed = []
    for package, cmds in (("iproute2", ["ss"]), ("iptables", ["iptables", "ip6tables",
                           "iptables-restore", "ip6tables-restore"]), ("ufw", ["ufw"])):
        if not all(shutil.which(cmd) for cmd in cmds):
            needed.append(package)
    if not needed:
        return
    require(shutil.which("apt-get"), "Missing packages: " + ", ".join(needed))
    # Never remove a competing firewall or persistent rules manager unattended.
    env = dict(os.environ, DEBIAN_FRONTEND="noninteractive", NEEDRESTART_MODE="l")
    for args in (["update"], ["install", "-y", "--no-remove", "--no-install-recommends", *needed]):
        subprocess.run(["apt-get", "-o", "DPkg::Lock::Timeout=60", *args],
                       env=env, stdin=subprocess.DEVNULL, check=True)


def detect_ssh():
    sockets = set()
    for unit in ("ssh.socket", "sshd.socket"):
        result = subprocess.run(["systemctl", "show", "--property=Listen", "--value", unit],
                                capture_output=True, text=True, timeout=10)
        if result.returncode == 0:
            sockets.update(re.findall(r"(\S+) \(Stream\)", result.stdout))
    ports = set()
    for line in run("ss", "-H", "-ltnp").splitlines():
        fields = line.split(None, 5)
        if len(fields) != 6:
            continue
        endpoint, owners = fields[3], fields[5]
        host, _, port = endpoint.rpartition(":")
        if not port.isdecimal() or not 1 <= int(port) <= 65535:
            continue
        if host != "*" and ip.ip_address(host.strip("[]").split("%")[0]).is_loopback:
            continue
        # Exclude session-owned SSH reverse forwards and unrelated systemd sockets.
        daemon = re.search(r'\("(?:sshd|dropbear)",pid=(\d+),', owners)
        if daemon:
            try:
                cmd = Path("/proc", daemon[1], "cmdline").read_bytes()
            except OSError:
                continue
            if cmd.startswith(b"sshd: ") and b"[listener]" not in cmd:
                continue
        elif not ('"systemd",pid=1,' in owners and
                  (endpoint in sockets or port in sockets or
                   (host == "*" and f"[::]:{port}" in sockets))):
            continue
        ports.add(int(port))
    conn = os.environ.get("SSH_CONNECTION", "").split()
    if len(conn) == 4:
        require(conn[-1].isdigit() and int(conn[-1]) in ports,
                "Current SSH port is not a confirmed listener")
    require(ports, "No external SSH listener confirmed. UFW will not be enabled.")
    print("Detected SSH TCP ports:", *sorted(ports), flush=True)
    return sorted(ports)


def ssh_allowed(port):
    status = run("ufw", "status")
    return all(re.search(r"(?m)^" + str(port) + r"/tcp" + tag +
                         r"\s+ALLOW(?: IN)?\s+Anywhere" + tag + r"[ \t]*(?:#.*)?$",
                         status) for tag in ("", r" \(v6\)"))


def activate_ufw(ports, install):
    active = "Status: active" in run("ufw", "status")
    if active:
        if install:
            rules = run("ufw", "show", "added").splitlines()
            simple = all(re.fullmatch(r"ufw allow (?:[0-9]+(?:/tcp|/udp)?|OpenSSH)", line)
                         for line in rules if line.startswith("ufw "))
            for p in ports:
                if ssh_allowed(p):
                    print(f"SSH {p}/tcp already allowed on IPv4 and IPv6")
                elif simple and not any("OpenSSH" in line for line in rules):
                    run("ufw", "allow", f"{p}/tcp")
                    require(ssh_allowed(p), f"Check UFW access to {p}/tcp")
                else:
                    print(f"Preserving existing custom UFW policy. Verify SSH {p}/tcp manually.")
        return None
    require(install and ports, "Run install first to activate UFW")
    require(shutil.which("systemd-run"), "systemd-run required for activation rollback")
    # Do not override hand-written restrictions on a previously disabled firewall.
    existing = run("ufw", "show", "added").splitlines()
    for rule in existing:
        if not rule.startswith("ufw "):
            continue
        require(re.fullmatch(r"ufw allow (?:[0-9]+(?:/tcp|/udp)?|OpenSSH)", rule),
                "Review pre-existing custom UFW rules before enabling manually")
    print("First activation: other inbound services may need explicit allow rules.", flush=True)
    for p in ports:
        run("ufw", "allow", f"{p}/tcp")
    require(ports == detect_ssh(), "SSH listeners changed during setup")
    task = f"{NAME}-rescue-{os.getpid()}"
    run("systemd-run", "--unit=" + task, "--on-active=5min", "--timer-property=AccuracySec=1s",
        shutil.which("ufw"), "--force", "disable")
    try:
        run("ufw", "--force", "enable")
        require("Status: active" in run("ufw", "status") and all(map(ssh_allowed, ports)),
                "SSH dual-stack allow check failed")
        run("systemctl", "enable", "ufw.service")
        return task
    except BaseException:
        abort_activation(task)
        raise


def abort_activation(task):
    run("ufw", "--force", "disable")
    run("systemctl", "stop", task + ".timer")
    print("Reverted UFW to inactive. Prepared SSH allow entries retained.", file=sys.stderr)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("install", "check", "update", "status", "rollback", "remove"))
    parser.add_argument("--accept-change", action="store_true",
                        help="Allow a reviewed list-size change, still checking peers and CIDRs")
    args = parser.parse_args()
    require(os.geteuid() == 0, "Run as root")
    os.environ.update(PATH="/usr/sbin:/usr/bin:/sbin:/bin", LC_ALL="C")
    os.umask(0o022)
    require(sys.version_info >= (3, 9), "Python 3.9+ required")
    installing = args.action == "install"
    if installing:
        require(Path("/run/systemd/system").is_dir(), "systemd required")
        timer_paths()
        ensure_packages()
    os.umask(0o077)
    for name in ("ufw", "iptables", "ip6tables", "iptables-restore", "ip6tables-restore", "ss"):
        require(shutil.which(name), f"Missing tool: {name}")
    if args.action in ("install", "check", "update"):
        require(shutil.which("curl"), "curl required")
    STATE.mkdir(mode=0o700, exist_ok=True)
    require(not STATE.is_symlink() and STATE.stat().st_uid == 0 and
            STATE.stat().st_mode & 0o077 == 0, "Unsafe state directory permissions")
    with (STATE / "lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        require(re.search(r'(?m)^IPV6=["\x27]?yes["\x27]?\s*$', Path("/etc/default/ufw").read_text()),
                "Dual-stack UFW required")
        fresh = installing and "Status: active" not in run("ufw", "status")
        ports = detect_ssh() if installing else []
        prefetched = fetch_all() if fresh else None
        if prefetched:
            guard(prefetched, {4: [], 6: []})
        task = activate_ufw(ports, installing)
        try:
            families = [Family(4), Family(6)]
            old = {f.v: f.old for f in families}
            if args.action == "status":
                for f in families:
                    f.verify(f.old)
                    print(f"IPv{f.v}: {len(f.old)} verified rules")
                stamp = STATE / "last-success"
                if stamp.exists():
                    print("Last source refresh:", stamp.read_text().strip())
                return
            if args.action == "remove":
                timer = UNITS / (NAME + ".timer")
                if timer.exists() and timer.read_text() == TIMER:
                    run("systemctl", "disable", "--now", NAME+".timer")
                apply(families, {4: [], 6: []})
                print("Rules removed. Any local executable, disabled units and backups are retained.")
                return
            if args.action == "rollback":
                rows = previous()
                guard(rows, old, True)
                apply(families, rows)
                return
            rows = prefetched or fetch_all()
            if args.action == "check":
                for v in rows:
                    for sign, changes in (("+", set(rows[v])-set(old[v])), ("-", set(old[v])-set(rows[v]))):
                        print(f"IPv{v} {sign}{len(changes)}")
                        if old[v]:
                            for g, net in sorted(changes):
                                print(sign, g, net)
            guard(rows, old, args.accept_change)
            apply(families, rows, check=args.action == "check")
            if args.action != "check":
                write(STATE / "last-success", time.strftime("%Y-%m-%d %H:%M:%S UTC\n", time.gmtime()))
            if args.action == "install":
                timer_setup()
                if task:
                    require(ports == detect_ssh() and all(map(ssh_allowed, ports)),
                            "SSH check failed after rule installation")
                    run("systemctl", "is-active", task + ".timer")
                    run("systemctl", "stop", task + ".timer")
        except BaseException:
            if task:
                abort_activation(task)
            raise


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print(f"{NAME}: {exc}", file=sys.stderr)
        sys.exit(1)
