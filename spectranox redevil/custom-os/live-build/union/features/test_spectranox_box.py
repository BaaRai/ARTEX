"""Tests for spectranox-box. Run: python3 -m pytest test_spectranox_box.py

The real runs need bubblewrap, a normal user and a system that allows user
namespaces; without them they are skipped and say why.
"""
import importlib.machinery
import importlib.util
import io
import json
import os
import pty
import re
import select
import shutil
import struct
import subprocess
import sys
import time
import zlib

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
PROGRAM = os.path.join(HERE, "spectranox-box")
if not sys.platform.startswith("linux"):
    pytest.skip("Linux only", allow_module_level=True)

sys.dont_write_bytecode = True
_loader = importlib.machinery.SourceFileLoader("spectranox_box", PROGRAM)
_spec = importlib.util.spec_from_loader("spectranox_box", _loader)
sb = importlib.util.module_from_spec(_spec)
_loader.exec_module(sb)


def can_box():
    if os.geteuid() == 0 or not os.path.exists("/usr/bin/bwrap"):
        return False
    return subprocess.run(["/usr/bin/bwrap", "--unshare-all", "--ro-bind", "/", "/", "/usr/bin/true"],
                          capture_output=True).returncode == 0


real = pytest.mark.skipif(not can_box(), reason="closed boxes cannot be made here (root, no bwrap, or not allowed)")
needs_net_tool = pytest.mark.skipif(not shutil.which("pasta"), reason="pasta is missing")


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    for name in ("XDG_DATA_HOME", "XDG_RUNTIME_DIR", "DISPLAY"):
        monkeypatch.delenv(name, raising=False)
    (tmp_path / "private.txt").write_text("private words")
    return tmp_path


def box(*args, **more):
    return subprocess.run([PROGRAM, *map(str, args)], capture_output=True, text=True, timeout=120,
                          stdin=subprocess.DEVNULL, **more)


def ok(*args, **more):
    done = box(*args, **more)
    assert done.returncode == 0, done.stdout + done.stderr
    return done.stdout


def refused(*args):
    """One plain sentence, a non-zero code, and nothing from inside the program."""
    done = box(*args)
    assert done.returncode != 0
    assert done.stderr.strip()
    for leak in ("Traceback", "Error", "Errno", ".py", "bwrap", "spectranox-features", "/run/", "None"):
        assert leak not in done.stderr
    return done.stderr


def in_terminal(args, answers, timeout=60):
    """Run with a real terminal; answers = [(text to wait for, keys to send)]."""
    pid, fd = pty.fork()
    if pid == 0:
        os.execv(PROGRAM, [PROGRAM, *map(str, args)])
    seen, answers, end = b"", list(answers), time.time() + timeout
    mark = 0
    while time.time() < end:
        if select.select([fd], [], [], 0.2)[0]:
            try:
                data = os.read(fd, 65536)
            except OSError:
                break
            if not data:
                break
            seen += data
        while answers and answers[0][0].encode() in seen[mark:]:
            mark = seen.index(answers[0][0].encode(), mark) + len(answers[0][0])
            time.sleep(0.2)
            os.write(fd, answers.pop(0)[1].encode())
    else:
        os.kill(pid, 9)
    code = os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1])
    os.close(fd)
    return code, seen.decode(errors="replace")


# ---------------------------------------------------------------- names, words, addresses

@pytest.mark.parametrize("name", ["work", "A1", "my-box", "x" * 31])
def test_good_names(name):
    assert sb.check_name(name) == name


@pytest.mark.parametrize("name", ["", "../x", "a/b", ".", "..", "-x", "a b", "a\n", "x" * 32, "a.b", "é", "a\0", None])
def test_bad_names(name):
    with pytest.raises(sb.Plain):
        sb.check_name(name)


@pytest.mark.parametrize("path", ["../x", "a/../../x", "/etc/passwd", "", "/", "~/../x", "/home/user/../x"])
def test_path_tricks_into_a_box(path):
    with pytest.raises(sb.Plain):
        sb.box_path_parts(path)


def test_box_paths():
    assert sb.box_path_parts("a/./b") == ["a", "b"]
    assert sb.box_path_parts("/home/user/a") == ["a"]
    assert sb.box_path_parts("~/a") == ["a"]


@pytest.mark.parametrize("bad,good", [("-rf", "rf"), ("..", "file"), ("a\x1b[2Jb", "a_[2Jb"), ("a\nb", "a_b"),
                                      ("---", "file"), ("ok.txt", "ok.txt")])
def test_file_names_from_a_box(bad, good):
    assert sb.safe_filename(bad) == good


@pytest.mark.parametrize("text,result", [
    ("example.com", ("example.com", None)), ("example.com:443", ("example.com", 443)),
    ("10.0.0.5:22", ("10.0.0.5/32", 22)), ("10.0.0.7/24", ("10.0.0.0/24", None)),
    ("[2001:db8::1]:80", ("2001:db8::1/128", 80)), ("2001:db8::1", ("2001:db8::1/128", None)),
    ("x:99999", None), ("x:0", None), ("1.2.3", None), ("a b", None), ("x;flush", None), ("a}", None),
    ("x\naccept", None), ("example.com\n", None), ("", None), (5, None)])
def test_addresses(text, result):
    assert sb.parse_address(text) == result


def test_rules_close_everything_else():
    rules = sb.firewall_rules(["example.com:443", "2001:db8::/32"],
                              lookup=lambda h: ["192.0.2.1"] if h == "example.com" else [h])
    assert "policy drop" in rules
    assert "ip daddr 192.0.2.1 meta l4proto { tcp, udp } th dport 443 accept" in rules
    assert "ip6 daddr 2001:db8::/32 accept" in rules
    assert rules.count("{") == rules.count("}")


# ---------------------------------------------------------------- reading commands

def test_parse_run_keeps_command_untouched():
    args = sb.parse(["run", "work", "--", "ls", "--colour", "--", "-x"])
    assert (args.name, args.command, args.window) == ("work", ["ls", "--colour", "--", "-x"], None)
    assert sb.parse(["run", "work"]).command == []
    assert sb.parse(["run", "work", "--no-window", "--", "x"]).window is False


def test_parse_create_and_copy():
    args = sb.parse(["create", "a", "--no-network", "--colour", "red"])
    assert args.no_network and args.colour == "red"
    assert sb.parse(["create", "a"]).colour == "blue"
    assert sb.parse(["copy", "f", "--from", "a"]).source_box == "a"
    assert sb.parse(["network", "a", "only", "x", "y"]).addresses == ["x", "y"]


@pytest.mark.parametrize("argv", [["nonsense"], ["create"], ["create", "a", "--colour", "pink"], ["move", "f"],
                                  ["run", "a", "ls"], ["run", "a", "--"], ["network", "a", "maybe"],
                                  ["create", "a", "--no-net"], ["convert-pdf", "f", "--dpi", "x"]])
def test_parse_refuses(argv):
    with pytest.raises(sb.Plain):
        sb.parse(argv)


def test_words_for_users():
    out = ok("help")
    source = open(PROGRAM, encoding="utf-8").read().lower()
    for word in ("qubes", "kali"):
        assert word not in source
    for action in sb.build_parser()._subparsers._group_actions[0].choices:
        assert (action in out) == (action not in ("color", "firewall"))
    assert "not as strong as separate virtual computers" in out
    assert ok() == out


# ---------------------------------------------------------------- the command lines

def pairs(command, option, size=2):
    return [tuple(command[i + 1:i + 1 + size]) for i, word in enumerate(command[:command.index("--")]) if word == option]


def line(launch, **more):
    more = {"uid": 1000, "exists": lambda p: True, "islink": lambda p: p in ("/bin", "/etc/resolv.conf"),
            "readlink": lambda p: "usr/bin" if p == "/bin" else "../run/resolvconf/resolv.conf", **more}
    return sb.bwrap_command(launch, "/rt", more.pop("own_terminal", False), **more)


def test_line_for_a_closed_box():
    c = line(sb.Launch("safe", ["ls", "--", "-l"], home="/data/safe/home"))
    assert c[0] == "/usr/bin/bwrap"
    for word in ("--unshare-user", "--unshare-net", "--unshare-pid", "--unshare-ipc", "--unshare-uts",
                 "--die-with-parent", "--new-session", "--clearenv"):
        assert word in c
    assert ("ALL",) in pairs(c, "--cap-drop", 1)
    assert pairs(c, "--bind") == [("/data/safe/home", "/home/user")]
    assert ("/usr", "/usr") in pairs(c, "--ro-bind") and ("/etc", "/etc") in pairs(c, "--ro-bind")
    assert ("usr/bin", "/bin") in pairs(c, "--symlink")
    for hidden in ("/tmp", "/run", "/etc/spectranox"):
        assert (hidden,) in pairs(c, "--tmpfs", 1)
    assert c[c.index("--") + 1:] == ["ls", "--", "-l"]
    assert not any("resolv" in word or "X11" in word for word in c)
    assert "--disable-userns" not in c


def test_line_never_shows_real_home_or_root():
    for launch in (sb.Launch("a", ["x"]), sb.Launch("a", ["x"], home="/d/a/home", network=True)):
        c = line(launch)
        sources = [s for o in ("--bind", "--ro-bind", "--dev-bind") for s, _ in pairs(c, o)]
        assert not {"/", "/home", "/root", "/run", "/tmp", "/var", os.path.expanduser("~")} & set(sources)


def test_line_with_network_terminal_and_window():
    launch = sb.Launch("work", ["x"], home="/h", network=True)
    launch.display = 7
    c = line(launch, own_terminal=True)
    assert "--unshare-net" not in c and "--new-session" not in c
    assert ("/rt/resolv.conf", "/run/resolvconf/resolv.conf") in pairs(c, "--ro-bind")
    assert ("/tmp/.X11-unix/X7", "/tmp/.X11-unix/X7") in pairs(c, "--ro-bind")
    assert ("DISPLAY", ":7") in pairs(c, "--setenv")


def test_line_for_one_time_and_converter():
    c = line(sb.Launch("t", ["x"], files=[("/a/b.pdf", "/run/in/document.pdf")], strict=True))
    assert ("/home/user",) in pairs(c, "--tmpfs", 1) and not pairs(c, "--bind")
    assert "--disable-userns" in c and "--unshare-net" in c
    assert ("/a/b.pdf", "/run/in/document.pdf") in pairs(c, "--ro-bind")


def test_network_line():
    c = sb.network_command(["bwrap", "x"], "/rt", True)
    assert c[0] == "/usr/bin/pasta" and "--no-map-gw" in c
    for option in ("-t", "-u", "-T", "-U"):
        assert c[c.index(option) + 1] == "none"
    script = c[c.index("-c") + 1]
    assert script.index("nft") < script.index("exec") and "|| exit 1" in script
    assert c[-2:] == ["bwrap", "x"]
    assert "nft" not in " ".join(sb.network_command(["b"], "/rt", False))


# ---------------------------------------------------------------- stored settings

def test_settings_never_open_the_network_by_accident(home):
    b = sb.Box("a")
    b.make()
    for text, network in (('{"network": "no"}', False), ("{}", False), ('{"network": true}', True)):
        open(b.settings_file, "w").write(text)
        assert sb.Box.load("a").network is network
    open(b.settings_file, "w").write("broken")
    with pytest.raises(sb.Plain):
        sb.Box.load("a")


def test_create_list_remove(home):
    assert "no boxes yet" in ok("list")
    ok("create", "work", "--colour", "green")
    ok("create", "keys", "--no-network", "--colour", "red")
    assert re.search(r"keys\s+red\s+closed\s+no network\nwork\s+green\s+closed\s+network\n", ok("list"))
    assert "already a box" in refused("create", "work")
    assert "needs your yes" in refused("remove", "work")
    ok("remove", "work", "--yes")
    assert "no box called" in refused("remove", "work", "--yes")
    assert oct(os.stat(sb.data_dir()).st_mode)[-3:] == "700"


def test_remove_asks(home):
    ok("create", "a")
    code, text = in_terminal(["remove", "a"], [("[y/N]", "n\n")])
    assert code == 1 and "Nothing was deleted" in text
    code, text = in_terminal(["remove", "a"], [("[y/N]", "y\n")])
    assert code == 0 and not os.path.exists(sb.Box("a").dir)


def test_firewall_is_the_same_as_network(home):
    ok("create", "a")
    for state, network, allow in (("off", False, []), ("on", True, []), ("only", True, ["10.0.0.5:22"])):
        answers = []
        for word in ("network", "firewall"):
            answers.append(ok(word, "a", state, *allow))
            box_now = sb.Box.load("a")
            assert (box_now.network, box_now.allow) == (network, allow)
        assert answers[0] == answers[1]


def test_note_colour_check(home):
    ok("create", "a")
    ok("note", "a", "for", "the\x1b[2J", "bank")
    ok("colour", "a", "red")
    assert "for the?[2J bank" in ok("list")
    assert "is closed (red, network)" in ok("check", "a")
    refused("colour", "a", "pink")
    refused("pause", "a")
    assert "cleared" in ok("note", "a")


def test_allow_list_with_nothing_readable_closes_the_network(home):
    b = sb.Box("a")
    b.make()
    open(b.settings_file, "w").write('{"network": true, "allow": ["bad address"]}')
    assert sb.Box.load("a").network is False


def test_network_command(home):
    ok("create", "a")
    assert "has no network" in ok("network", "a", "off")
    assert "can reach" not in ok("network", "a", "on")
    assert "only: example.com:443" in ok("network", "a", "only", "example.com:443")
    assert sb.Box.load("a").allow == ["example.com:443"]
    refused("network", "a", "only")
    refused("network", "a", "only", "x y")
    ok("network", "a", "off")
    assert (sb.Box.load("a").network, sb.Box.load("a").allow) == (False, [])


# ---------------------------------------------------------------- copying

def test_copy_in_out_and_move(home):
    ok("create", "a")
    ok("create", "b")
    inside = home / ".local/share/spectranox/boxes/a/home"
    ok("copy", home / "private.txt", "--to", "a")
    ok("copy", home / "private.txt", "--to", "a")
    assert sorted(os.listdir(inside / "Incoming")) == ["private-2.txt", "private.txt"]
    ok("copy", "Incoming/private.txt", "--from", "a")
    assert (home / "Incoming/a/private.txt").read_text() == "private words"
    ok("copy", "Incoming/private.txt", "--from", "a", "--to", "b")
    ok("move", home / "private.txt", "--to", "b")
    assert not (home / "private.txt").exists()
    assert sorted(os.listdir(home / ".local/share/spectranox/boxes/b/home/Incoming")) == ["private-2.txt", "private.txt"]


def test_copy_does_not_follow_planted_links(home):
    ok("create", "a")
    inside = home / ".local/share/spectranox/boxes/a/home"
    os.symlink(home / "private.txt", inside / "link")
    os.symlink(home, inside / "folder")
    os.mkfifo(inside / "pipe")
    for path in ("link", "folder/private.txt", "pipe", "../box.json", "missing"):
        refused("copy", path, "--from", "a")
    os.mkdir(inside / "d")
    os.symlink(home / "private.txt", inside / "d/link")
    assert "Left out: 1" in ok("copy", "d", "--from", "a")
    assert os.listdir(home / "Incoming/a/d") == []
    os.rmdir(inside / "Incoming")
    os.symlink(home, inside / "Incoming")
    refused("copy", home / "private.txt", "--to", "a")
    assert not (home / "private-2.txt").exists()


def test_copy_folder_containing_the_box(home):
    ok("create", "a")
    refused("copy", home, "--to", "a")


def test_move_folder_with_links_keeps_original(home):
    ok("create", "a")
    os.mkdir(home / "d")
    os.symlink("/etc/passwd", home / "d/l")
    refused("move", home / "d", "--to", "a")
    assert (home / "d").exists()


# ---------------------------------------------------------------- reading converter output

class Fake(sb.Pipe):
    def __init__(self, data):
        self.source, self.data, self.idle = io.BytesIO(data), b"", 1

    def fill(self):
        piece = self.source.read(7)
        self.data += piece
        return bool(piece)


def test_read_ppm():
    pipe = Fake(b"P6\n2 1\n255\nabcdef" * 2)
    assert sb.read_ppm(pipe) == (2, 1, b"abcdef")
    assert sb.read_ppm(pipe) == (2, 1, b"abcdef")
    assert sb.read_ppm(pipe) is None


@pytest.mark.parametrize("data", [b"P5\n1 1\n255\nabc", b"P6\n99999 99999\n255\n", b"P6\n0 1\n255\n", b"P6\n2 2\n255\nab",
                                  b"P6\n1 1\n65535\nabcdef", b"x" * 500, b"P6\n-1 5\n255\n"])
def test_read_ppm_refuses(data):
    with pytest.raises(sb.Plain):
        sb.read_ppm(Fake(data))


def test_png_is_correct():
    out = io.BytesIO()
    sb.write_png(out, 2, 2, bytes(range(16)))
    data = out.getvalue()
    assert data[:8] == b"\x89PNG\r\n\x1a\n"
    at, packed, kinds = 8, b"", []
    while at < len(data):
        size = struct.unpack(">I", data[at:at + 4])[0]
        body = data[at + 4:at + 8 + size]
        assert struct.unpack(">I", data[at + 8 + size:at + 12 + size])[0] == zlib.crc32(body)
        kinds.append(body[:4])
        packed += body[4:] if body[:4] == b"IDAT" else b""
        at += 12 + size
    assert kinds[0] == b"IHDR" and kinds[-1] == b"IEND"
    assert zlib.decompress(packed) == b"\0" + bytes(range(8)) + b"\0" + bytes(range(8, 16))


def test_viewer_choice():
    have = lambda name: name if name in ("atril", "ristretto", "mousepad") else None
    assert sb.viewer_for("a.PDF", have) == ["atril"]
    assert sb.viewer_for("a.png", have) == ["ristretto"]
    assert sb.viewer_for("a.sh", have) == ["mousepad"]
    assert sb.viewer_for("noending", have) == ["mousepad"]


# ---------------------------------------------------------------- real boxes

@real
def test_real_box_sees_nothing_of_the_user(home):
    ok("create", "a", "--no-network")
    out = ok("run", "a", "--", "sh", "-c",
             f"cat {home}/private.txt; ls /home; hostname; touch /usr/x /etc/x; echo kept > ~/kept; grep CapEff /proc/self/status")
    assert "private words" not in out and out.splitlines()[:2] == ["user", "a"]
    assert "CapEff:\t0000000000000000" in out
    assert ok("run", "a", "--", "cat", "kept") == "kept\n"
    assert box("run", "a", "--", "sh", "-c", "exit 7").returncode == 7
    assert "no program called" in refused("run", "a", "--", "surely-not-there")


@real
def test_real_no_network(home):
    out = ok("throwaway", "--no-network", "--", "sh", "-c", "ls /sys 2>/dev/null; tail -n +3 /proc/net/dev")
    assert [row.split(":")[0].strip() for row in out.splitlines()] == ["lo"]


@real
@needs_net_tool
def test_real_network_cannot_reach_this_computer(home):
    import http.server
    import threading
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), http.server.SimpleHTTPRequestHandler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    probe = f"import socket; socket.create_connection(('127.0.0.1', {server.server_port}), 3)"
    try:
        assert subprocess.run(["python3", "-c", probe]).returncode == 0
        assert box("throwaway", "--", "python3", "-c", probe).returncode == 1
    finally:
        server.shutdown()


@real
@needs_net_tool
@pytest.mark.skipif(not shutil.which("nft", path="/usr/sbin"), reason="nft is missing")
def test_real_rules_hold_and_cannot_be_changed(home):
    ok("create", "a")
    ok("network", "a", "only", "192.0.2.1:80")
    assert box("run", "a", "--", "/usr/sbin/nft", "flush", "ruleset").returncode != 0
    probe = ("import socket\nfor a in (('192.0.2.1',80),('192.0.2.2',80)):\n"
             " s=socket.socket(); s.settimeout(2)\n try: s.connect(a); print('open')\n"
             " except TimeoutError: print('silent')\n except OSError as e: print('refused')")
    out = ok("run", "a", "--", "python3", "-c", probe)
    assert out.splitlines()[1] == "silent"


@real
def test_real_throwaway_leaves_nothing(home):
    before = sorted(str(p) for p in home.rglob("*"))
    assert ok("throwaway", "--no-network", "--", "sh", "-c", "echo x > ~/f; ls ~") == "f\n"
    assert sorted(str(p) for p in home.rglob("*")) == before


@real
def test_real_terminal(home):
    ok("create", "a", "--no-network")
    code, text = in_terminal(["run", "a"], [("$ ", "tty; echo sum $((40+2))\n"), ("sum 42", ""), ("$ ", "exit 5\n")])
    assert code == 5 and "sum 42" in text and "You are now in box" in text


@real
@pytest.mark.parametrize("network", [[], pytest.param(["on"], marks=needs_net_tool)])
def test_real_stop_ends_everything(home, network):
    ok("create", "a", *([] if network else ["--no-network"]))
    mark = f"9{os.getpid()}"
    running = subprocess.Popen([PROGRAM, "run", "a", "--", "sleep", mark], stdin=subprocess.DEVNULL)
    for _ in range(100):
        if subprocess.run(["pgrep", "-fx", f"sleep {mark}"], capture_output=True).returncode == 0:
            break
        time.sleep(0.1)
    else:
        pytest.fail("did not start")
    assert "sleep" in ok("check", "a")
    ok("pause", "a")
    assert "paused" in ok("list")
    ok("continue", "a")
    assert re.search(r"\bopen\b", ok("list"))
    ok("pause", "a")
    assert "is open" in refused("remove", "a", "--yes")
    assert "is closed" in ok("stop", "a")
    assert running.wait(10) == 143
    time.sleep(0.3)
    assert subprocess.run(["pgrep", "-fx", f"sleep {mark}"], capture_output=True).returncode == 1
    ok("remove", "a", "--yes")


@real
def test_real_clone_and_locked_folders(home):
    ok("create", "a", "--no-network")
    ok("run", "a", "--", "sh", "-c", "echo hi > f; mkdir -p l/m; echo x > l/m/n; ln -s /etc e")
    ok("clone", "a", "b")
    assert ok("run", "b", "--", "sh", "-c", "cat f l/m/n; readlink e") == "hi\nx\n/etc\n"
    ok("run", "a", "--", "chmod", "0", "l/m", "l")
    ok("remove", "a", "--yes")
    assert not os.path.exists(sb.Box("a").dir)


@real
@pytest.mark.skipif(not shutil.which("pdftoppm"), reason="pdftoppm is missing")
def test_real_convert_pdf(home):
    with open(home / "in.pdf", "wb") as f:
        pdf = sb.PdfWriter(f, 72)
        pdf.page(200, 100, b"\xff\0\0" * 20000)
        pdf.page(100, 200, b"\0\0\xff" * 20000)
        pdf.finish()
    out = ok("convert-pdf", home / "in.pdf")
    assert "2 pages" in out
    info = subprocess.run(["pdfinfo", str(home / "in-clean.pdf")], capture_output=True, text=True)
    assert re.search(r"Pages:\s+2", info.stdout) and "200.16 x 100.32" in info.stdout and not info.stderr
    dots = subprocess.run(["pdftoppm", "-r", "72", str(home / "in-clean.pdf")], capture_output=True).stdout
    first, second = (sb.read_ppm(pipe) for pipe in [Fake(dots)] * 2)
    assert first[2][len(first[2]) // 6 * 3:][:3] == b"\xff\0\0"
    assert second[2][len(second[2]) // 6 * 3:][:3] == b"\0\0\xff"
    ok("convert-pdf", home / "in.pdf")
    assert (home / "in-clean-2.pdf").exists()
    (home / "bad.pdf").write_text("not a pdf")
    refused("convert-pdf", home / "bad.pdf")
    assert not (home / "bad-clean.pdf").exists()


@real
@pytest.mark.skipif(not (shutil.which("magick") or shutil.which("convert")), reason="ImageMagick is missing")
def test_real_convert_image(home):
    with open(home / "in.png", "wb") as f:
        sb.write_png(f, 3, 2, bytes([10, 20, 30, 255, 200, 0, 0, 128, 0, 0, 0, 0]) * 2)
        f.write(b"HIDDEN")
    ok("convert-image", home / "in.png")
    clean = (home / "in-clean.png").read_bytes()
    assert b"HIDDEN" not in clean and clean[16:26] == struct.pack(">IIBB", 3, 2, 8, 6)
    (home / "bad.jpg").write_text("no picture")
    refused("convert-image", home / "bad.jpg")
    assert not (home / "bad-clean.png").exists()


@real
@pytest.mark.skipif(not shutil.which("gpg"), reason="gpg is missing")
def test_real_keys_stay_in_their_box(home):
    ok("create", "net")
    assert "has a network" in refused("sign", home / "private.txt", "--with", "net")
    ok("create", "keys", "--no-network")
    ok("run", "keys", "--", "gpg", "--batch", "--quiet", "--pinentry-mode", "loopback", "--passphrase", "open sesame",
       "--quick-generate-key", "Test <test@example.invalid>", "default", "default", "never")
    assert "needs your yes" in refused("sign", home / "private.txt", "--with", "keys")
    ask = [("[y/N]", "y\n"), ("passphrase", "open sesame\n")]
    code, text = in_terminal(["sign", home / "private.txt", "--with", "keys"], ask)
    assert code == 0, text
    assert b"BEGIN PGP SIGNATURE" in (home / "private.txt.asc").read_bytes()
    public = ok("run", "keys", "--", "gpg", "--armor", "--export")
    outside = home / "g"
    outside.mkdir(mode=0o700)
    gpg = ["gpg", "--homedir", str(outside), "--batch", "--quiet"]
    subprocess.run(gpg + ["--import"], input=public, text=True, check=True)
    subprocess.run(gpg + ["--verify", str(home / "private.txt.asc"), str(home / "private.txt")], check=True)
    subprocess.run(gpg + ["--trust-model", "always", "-r", "test@example.invalid", "-o", str(home / "s.txt.gpg"),
                          "-e", str(home / "private.txt")], check=True)
    code, text = in_terminal(["decrypt", home / "s.txt.gpg", "--with", "keys"], ask)
    assert code == 0, text
    assert (home / "s.txt").read_text() == "private words"
    code, text = in_terminal(["decrypt", home / "private.txt", "--with", "keys"], ask[:1])
    assert code == 2 and "could not do this" in text


@real
@pytest.mark.skipif(not shutil.which("gpg"), reason="gpg is missing")
def test_real_backup_and_restore(home):
    ok("create", "a", "--no-network", "--colour", "purple")
    ok("run", "a", "--", "sh", "-c", "echo hello > f; ln -s /etc e")
    twice = [("backup: ", "long password\n"), ("again: ", "long password\n")]
    code, text = in_terminal(["backup", "a", "--to", home / "a.box"], twice)
    assert code == 0, text
    assert b"hello" not in (home / "a.box").read_bytes()
    code, text = in_terminal(["restore", home / "a.box", "--name", "b"], [("backup: ", "wrong password\n")])
    assert code == 2 and "password is wrong" in text
    code, text = in_terminal(["restore", home / "a.box", "--name", "b"], [("backup: ", "long password\n")])
    assert code == 0, text
    assert ok("run", "b", "--", "cat", "f") == "hello\n"
    restored = sb.Box.load("b")
    assert (restored.colour, restored.network) == ("purple", False)
    whole = (home / "a.box").read_bytes()
    (home / "cut.box").write_bytes(whole[:-40])
    code, text = in_terminal(["restore", home / "cut.box", "--name", "c"], [("backup: ", "long password\n")])
    assert code == 2 and not os.path.exists(sb.Box("c").dir), text


@real
def test_real_window_needs_a_desktop(home):
    assert "no desktop here" in refused("throwaway", "--no-network", "--window", "--", "true")


def test_refuses_administrator():
    if os.geteuid() == 0:
        assert "without sudo" in refused("list")
