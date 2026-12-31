#!/usr/bin/env python3
"""Nothing a user sees names the base system (the owner, 2026-12-23: "not mention kali in
any part of our os", and asked how far: "everything users see").

Tested here, on small stand-in trees with the same layout as the image and the ISO:
  - debrand_image.py, the unpacked system: menu, menu folders, autostart, themes and the
    settings that name them, browsers, terminal messages, an installed system's boot menu,
    and its apt hook (--after-update), which keeps it so after an update;
  - debrand_iso.py, the ISO's own files: boot menu lines, versioned kernel files, GRUB's
    version text (also inside efi.img), the graphical installer's banner, its answer file and
    the names of its steps, the label, and the checksum lists; and the installer's texts, which
    name Spectranox where they named the system the base is built from (the owner, 2026-12-24):
    in the start files and in the packages it loads from the medium, with the package index;
  - the installer's user-name check, run with stand-ins for what it talks to;
  - iso_maps in patch-iso-packages.sh, which maps the changed files into the new ISO.

Run in the builder container (Linux, root, dpkg-divert, cpio, mtools):
    cd /workspace/llm && PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v test_debranding
"""
import gzip
import hashlib
import re
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
SCRIPTS = HERE.parent / "live-build" / "scripts"
HOME_UI = HERE.parent / "live-build" / "home-ui"
IMAGE = SCRIPTS / "debrand_image.py"
ISO = SCRIPTS / "debrand_iso.py"
PATCH = SCRIPTS / "patch-iso-packages.sh"
ON_LINUX = sys.platform.startswith("linux")
ENV = dict(os.environ, PYTHONDONTWRITEBYTECODE="1", LC_ALL="C.UTF-8")


def have(cmd):
    return shutil.which(cmd) is not None


def write(path, data, mode=0o644):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(data, bytes):
        path.write_bytes(data)
    else:
        path.write_text(data, encoding="utf-8", newline="\n")
    path.chmod(mode)
    return path


def snapshot(root, skip=()):
    out = {}
    for dp, _ds, fs in os.walk(root):
        for f in fs:
            path = os.path.join(dp, f)
            rel = os.path.relpath(path, root)
            if rel in skip:
                continue
            st = os.lstat(path)
            out[rel] = (st.st_ino, st.st_mtime_ns, st.st_size, st.st_mode)
    return out


GRUB_TEXT = b"GNU GRUB  version %s\x00"


def grub_binary(version=b"2.14-5+kali1"):
    return b"\x7fELF" + b"\x00" * 60 + GRUB_TEXT + version + b"\x00tail"


SAMPLE_GRUB_CFG = """menuentry 'Spectranox Security OS GNU/Linux' --class spectranox --class gnu-linux --class gnu --class os $menuentry_id_option 'gnulinux-simple-df2efa07' {
	load_video
	echo	'Loading Linux 7.2.15+kali-amd64 ...'
	linux	/vmlinuz-7.2.15+kali-amd64 root=/dev/mapper/sxvg-root ro  quiet splash
	echo	'Loading initial ramdisk ...'
	initrd	/initrd.img-7.2.15+kali-amd64
}
submenu 'Advanced options for Spectranox Security OS GNU/Linux' $menuentry_id_option 'gnulinux-advanced-df2efa07' {
	menuentry 'Spectranox Security OS GNU/Linux, with Linux 7.2.15+kali-amd64 (recovery mode)' --class spectranox $menuentry_id_option 'gnulinux-7.2.15+kali-amd64-recovery-df2efa07' {
		linux	/boot/vmlinuz-7.2.15+kali-amd64 root=/dev/mapper/sxvg-root ro single
		initrd	/boot/initrd.img-7.2.15+kali-amd64
	}
}
"""


def make_root(root):
    """A system with every kind of place the base system's name shows in run 8's image."""
    apps = root / "usr/share/applications"
    write(apps / "kali-tweaks.desktop", "[Desktop Entry]\nType=Application\nName=Kali Tweaks\nExec=kali-tweaks\n")
    write(apps / "training.desktop",
          "[Desktop Entry]\nType=Application\nName=Training\nExec=exo-open --launch WebBrowser https://www.offsec.com/courses/\n")
    write(apps / "exploit-database.desktop",
          "[Desktop Entry]\nType=Application\nName=Exploit Database\nExec=exo-open --launch WebBrowser https://www.exploit-db.com/\n")
    write(apps / "sirikali.desktop", "[Desktop Entry]\nType=Application\nName=SiriKali\nExec=sirikali\n")
    write(apps / "nmap.desktop", "[Desktop Entry]\nType=Application\nName=nmap\nComment=Network mapper, as Kali ships it\n"
                                 "Comment[de]=Netzwerk-Scanner von Kali\nExec=nmap\n")
    write(apps / "kali-hidden.desktop", "[Desktop Entry]\nType=Application\nName=Kali Hidden\nNoDisplay=true\nExec=true\n")
    write(apps / "sub/kali-www.desktop", "[Desktop Entry]\nType=Application\nName=Kali Website\nExec=true\n")
    write(apps / "exploit-database-in-links.desktop", "[Desktop Entry]\nType=Application\nName=VulnHub\n"
                                                      "Exec=exo-open https://www.vulnhub.com/\nCategories=kali-kali-offsec-links;\n")
    dirs = root / "usr/share/desktop-directories"
    write(dirs / "kali-links.directory", "[Desktop Entry]\nType=Directory\nName=\u2022 Kali & OffSec Links\n"
                                         "Name[de]=Kali- und OffSec-Links\nIcon=kali-kali-offsec-links\n")
    write(dirs / "kali-info-gathering.directory", "[Desktop Entry]\nType=Directory\nName=01 - Information Gathering\n")
    write(root / "etc/xdg/autostart/kali-automount.desktop",
          "[Desktop Entry]\nType=Application\nName=Kali automount disabler\nComment=Kali turns automount off\nExec=true\n")
    write(root / "etc/xdg/autostart/fix-old-genmon-config.desktop",
          "[Desktop Entry]\nType=Application\nName=Update Kali's config for genmon plugin\nExec=true\nOnlyShowIn=XFCE;\n")
    themes = root / "usr/share/themes"
    write(themes / "Kali-Dark/index.theme",
          "[Desktop Entry]\nType=X-GNOME-Metatheme\nName=Kali-Dark\n\n[X-GNOME-Metatheme]\nGtkTheme=Kali-Dark\nMetacityTheme=Kali-Dark\n")
    write(themes / "Kali-Dark/xfwm4/themerc", "button_offset=0\n")
    write(themes / "Kali-Dark-xHiDPI/index.theme", "[Desktop Entry]\nName=Kali-Dark-xHiDPI\n")
    write(themes / "Kali-Dark/gtk-3.0/gtk.css",
          'headerbar { background: -gtk-scaled(url("assets/kali-headerbar-logo-dark.png"), url("assets/kali-headerbar-logo-dark@2.png")); }\n')
    write(themes / "Kali-Dark/gtk-3.0/assets/kali-headerbar-logo-dark.png", b"the base system's dragon")
    write(themes / "Kali-Dark/gtk-3.0/assets/kali-headerbar-logo-dark@2.png", b"the base system's dragon, twice")
    write(themes / "Kali-Dark/gtk-3.0/assets/check.png", b"check")
    write(themes / "Kali-Light/index.theme", "[Desktop Entry]\nName=Kali-Light\n")
    (themes / "Kali-Light/gtk-3.0").mkdir(parents=True)
    os.symlink("../../Kali-Dark/gtk-3.0/assets", themes / "Kali-Light/gtk-3.0/assets")
    write(root / "usr/share/qt6ct/colors/Kali-Dark.conf", "[ColorScheme]\n")
    (root / "usr/share/qt5ct/colors").mkdir(parents=True)
    os.symlink("../../qt6ct/colors/Kali-Dark.conf", root / "usr/share/qt5ct/colors/Kali-Dark.conf")
    write(root / "usr/share/icons/Papirus/48x48/apps/kali-menu.svg", "<svg><!-- the build's Spectranox shield --></svg>")
    write(root / "usr/share/backgrounds/kali/kali-dragon.jpg", b"jpg")
    write(root / "usr/share/kali-menu/install-packages", "#!/bin/sh\nheader='Message from Kali developers'\n", 0o755)
    write(root / "usr/share/gtksourceview-4/styles/Kali-Dark.xml",
          '<?xml version="1.0"?>\n<style-scheme id="Kali-Dark" _name="Kali Dark" version="1.0">\n</style-scheme>\n')
    xml = root / "etc/skel/.config/xfce4/xfconf/xfce-perchannel-xml"
    write(xml / "xsettings.xml", '<channel name="xsettings">\n  <property name="ThemeName" type="string" value="Kali-Dark"/>\n</channel>\n')
    write(xml / "xfwm4.xml", '<channel name="xfwm4">\n  <property name="theme" type="string" value="Kali-Dark-xHiDPI"/>\n</channel>\n')
    write(root / "etc/skel/.config/cherrytree/config.cfg", "[colors]\nrt_style_scheme=Kali-Dark\nother=SiriKali\n")
    write(root / "etc/lightdm/lightdm-gtk-greeter.conf", "[greeter]\ntheme-name=Kali-Dark\nicon-theme-name=Papirus-Dark\n")
    write(root / "usr/local/lib/spectranox/spectranox_os_actions.py", 'preferred_gtk = ("Kali-Dark", "Adwaita-dark")\n')
    write(root / "etc/spectranox/guard.json", json.dumps({"docs_url": "https://example.test/docs"}))
    write(root / "etc/os-release", 'NAME="Spectranox Security OS"\nVERSION_ID="1.0"\nID=spectranox\nID_LIKE=debian\n')
    dist = root / "usr/share/firefox-esr/distribution"
    write(dist / "distribution.ini", "[Global]\nid=Kali\nversion=1.0\nabout=Kali Linux distribution file\n\n"
                                     "[BookmarksToolbar]\nitem.1.title=OffSec\nitem.1.link=https://www.offsec.com/\n")
    write(dist / "policies.json", json.dumps({"policies": {"DisableTelemetry": True, "Homepage": {
        "URL": "file:///usr/share/kali-defaults/web/homepage.html"}}}))
    write(root / "etc/chromium/master_preferences", json.dumps({
        "homepage": "file:///usr/share/kali-defaults/web/homepage.html",
        "distribution": {"import_bookmarks_from_file": "/usr/share/chromium/initial_bookmarks.html"}}))
    write(root / "usr/bin/kali-deprecated", "#!/bin/sh\nprintf '\\342\\224\\217(Message from Kali developers)\\n'\n", 0o755)
    write(root / "usr/sbin/update-rc.d",
          '#!/usr/bin/perl\nprint STDERR "update-rc.d: As per Kali policy, $bn init script is left disabled.\\n";\n', 0o755)
    write(root / "usr/bin/plain-tool", "#!/bin/sh\necho SiriKali\n", 0o755)
    write(root / "usr/bin/kali-check-apt-sources",
          '#!/bin/sh\nNOTICE="No APT source is configured, see"\necho "$NOTICE https://www.kali.org/docs/general-use/kali-apt-sources/"\n', 0o755)
    write(root / "boot/vmlinuz-7.2.15+kali-amd64", b"kernel")
    write(root / "boot/initrd.img-7.2.15+kali-amd64", b"initramfs")
    write(root / "boot/grub/splash.png", b"png")
    write(root / "etc/grub.d/10_linux", "#!/bin/sh\necho base 10_linux\n", 0o755)
    (root / "var/lib/dpkg/info").mkdir(parents=True)
    write(root / "var/lib/dpkg/diversions", "")
    own_by_packages(root, {
        "themes-standin": ["/usr/share/themes", "/usr/share/themes/Kali-Dark", "/usr/share/themes/Kali-Dark/index.theme",
                           "/usr/share/themes/Kali-Dark/xfwm4/themerc", "/usr/share/themes/Kali-Dark/gtk-3.0/gtk.css",
                           "/usr/share/themes/Kali-Dark/gtk-3.0/assets/check.png",
                           "/usr/share/themes/Kali-Dark/gtk-3.0/assets/kali-headerbar-logo-dark.png",
                           "/usr/share/themes/Kali-Dark/gtk-3.0/assets/kali-headerbar-logo-dark@2.png",
                           "/usr/share/themes/Kali-Dark-xHiDPI", "/usr/share/themes/Kali-Dark-xHiDPI/index.theme",
                           "/usr/share/themes/Kali-Light", "/usr/share/themes/Kali-Light/index.theme",
                           "/usr/share/themes/Kali-Light/gtk-3.0/assets",
                           "/usr/share/gtksourceview-4/styles/Kali-Dark.xml", "/usr/share/qt6ct/colors/Kali-Dark.conf",
                           "/usr/share/qt5ct/colors/Kali-Dark.conf"],
        "icons-standin": ["/usr/share/icons/Papirus/48x48/apps/kali-menu.svg"],
        "grub-standin": ["/etc/grub.d/10_linux"],
    }, conffiles={"grub-standin": ["/etc/grub.d/10_linux"]})


def own_by_packages(root, owned, conffiles=None):
    """A package database in which these packages own these paths, as dpkg-query -S finds them."""
    stanzas = []
    for pkg, paths in owned.items():
        write(root / f"var/lib/dpkg/info/{pkg}.list", "".join(x + "\n" for x in paths))
        stanza = (f"Package: {pkg}\nStatus: install ok installed\nPriority: optional\nSection: misc\n"
                  f"Maintainer: Test <test@example.test>\nArchitecture: all\nVersion: 1\nDescription: a stand-in\n")
        if conffiles and pkg in conffiles:
            stanza += "Conffiles:\n" + "".join(f" {c} d41d8cd98f00b204e9800998ecf8427e\n" for c in conffiles[pkg])
        stanzas.append(stanza)
    write(root / "var/lib/dpkg/status", "\n".join(stanzas) + "\n")


def make_theme(folder):
    write(folder / "theme.txt", 'desktop-image: "../splash.png"\ndesktop-color: "#000000"\ntitle-text: ""\n+ boot_menu {\n  item_font = "Sans 15"\n  selected_item_pixmap_style = "select_*.png"\n}\n'
                                '+ label {\n  text = "Spectranox Security OS 1.0  (UEFI Boot)"\n}\n'
                                '+ label {\n  text = "Booting automatically in %d seconds  (press any arrow key to pause)"\n}\n')
    write(folder / "select_c.png", b"select")
    return folder


@unittest.skipUnless(ON_LINUX and have("dpkg-divert") and os.geteuid() == 0, "needs Linux, root and dpkg-divert (the builder)")
class DebrandImageTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="debrand-image-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.root = self.tmp / "root"
        make_root(self.root)
        self.theme = make_theme(self.tmp / "theme")

    def run_py(self, *args, script=IMAGE, env=None):
        return subprocess.run([sys.executable, str(script), *map(str, args)], capture_output=True, text=True,
                              timeout=300, env=env or ENV)

    def debrand(self):
        res = self.run_py(self.root, HOME_UI, self.theme)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        return res

    def check(self):
        res = self.run_py("--check", self.root)
        self.assertEqual(res.returncode, 0, res.stderr)
        return [line for line in res.stdout.splitlines() if line]

    def text(self, rel):
        return (self.root / rel).read_text(encoding="utf-8")

    def test_the_check_finds_every_kind_of_place_before(self):
        found = "\n".join(self.check())
        for what in ("menu entry kali-tweaks.desktop: Name=Kali Tweaks",
                     "menu entry training.desktop opens the base system's website",
                     "menu entry nmap.desktop: Comment=Network mapper, as Kali ships it",
                     "menu entry sub/kali-www.desktop: Name=Kali Website",
                     "autostart entry kali-automount.desktop: Name=Kali automount disabler",
                     "listed by name: /usr/share/themes/Kali-Dark",
                     "listed by name: /usr/share/gtksourceview-4/styles/Kali-Dark.xml",
                     "setting etc/skel/.config/xfce4/xfconf/xfce-perchannel-xml/xsettings.xml",
                     "setting etc/lightdm/lightdm-gtk-greeter.conf",
                     "browser usr/share/firefox-esr/distribution/distribution.ini",
                     "browser etc/chromium/master_preferences",
                     "message in /usr/bin/kali-deprecated: Message from Kali developers",
                     "message in /usr/sbin/update-rc.d: As per Kali policy",
                     "message in /usr/bin/kali-check-apt-sources: https://www.kali.org/docs/general-use/kali-apt-sources/",
                     "message in /usr/share/kali-menu/install-packages: Message from Kali developers",
                     "menu folder kali-links.directory",
                     "wallpaper /usr/share/backgrounds/kali is the base system's",
                     "boot menu: /etc/grub.d/10_linux is not Spectranox's",
                     "boot menu: /etc/grub.d/20_linux_xen is not Spectranox's",
                     "boot menu: /etc/grub.d/30_os-prober is not Spectranox's",
                     "autostart entry fix-old-genmon-config.desktop: Name=Update Kali's config for genmon plugin"):
            self.assertIn(what, found)
        for not_it in ("sirikali", "exploit-database", "kali-hidden", "kali-info-gathering", "plain-tool"):
            self.assertNotIn(not_it, found)

    def test_a_run_leaves_nothing_a_user_sees(self):
        res = self.debrand()
        self.assertIn("nothing a user sees names the base system", res.stdout)
        self.assertEqual(self.check(), [])
        over = self.root / "usr/local/share/applications"
        for name in ("kali-tweaks.desktop", "training.desktop", "sub/kali-www.desktop"):
            self.assertIn("NoDisplay=true", (over / name).read_text())
        for name in ("exploit-database.desktop", "sirikali.desktop", "kali-hidden.desktop"):
            self.assertFalse((over / name).exists(), name + " is not the base system's and stays as it is")
        nmap = (over / "nmap.desktop").read_text()
        self.assertIn("Name=nmap", nmap)
        self.assertNotIn("Comment", nmap)
        self.assertNotIn("NoDisplay", nmap)
        folder = self.text("usr/local/share/desktop-directories/kali-links.directory")
        self.assertIn("Name=\u2022 Links\n", folder)
        self.assertIn("Icon=applications-other", folder, "the folder's own picture was the base system's")
        self.assertNotIn("NoDisplay", folder, "what else is in the folder stays in the menu")
        self.assertNotIn("Name[de]", folder)
        self.assertFalse((over / "exploit-database-in-links.desktop").exists(), "VulnHub is not the base system's")
        self.assertFalse((self.root / "usr/local/share/desktop-directories/kali-info-gathering.directory").exists())
        auto = self.text("etc/xdg/autostart/kali-automount.desktop")
        self.assertIn("Name=Automount disabler", auto)
        self.assertNotIn("Comment", auto)
        self.assertIn("Name=Update config for genmon plugin\n", self.text("etc/xdg/autostart/fix-old-genmon-config.desktop"))
        # Themes: renamed with their own name lines; the settings follow, also the longer name.
        self.assertFalse((self.root / "usr/share/themes/Kali-Dark").exists())
        index = self.text("usr/share/themes/Spectranox-Dark/index.theme")
        self.assertIn("Name=Spectranox-Dark", index)
        self.assertIn("GtkTheme=Spectranox-Dark", index)
        self.assertTrue((self.root / "usr/share/themes/Spectranox-Dark/xfwm4/themerc").is_file())
        self.assertIn('id="Spectranox-Dark" _name="Spectranox Dark"', self.text("usr/share/gtksourceview-4/styles/Spectranox-Dark.xml"))
        # Inside a renamed theme, the files its text names are named so, and the header bar's mark is Spectranox's.
        assets = self.root / "usr/share/themes/Spectranox-Dark/gtk-3.0/assets"
        self.assertIn('url("assets/spectranox-headerbar-logo-dark.png")', self.text("usr/share/themes/Spectranox-Dark/gtk-3.0/gtk.css"))
        self.assertEqual((assets / "spectranox-headerbar-logo-dark.png").read_bytes(),
                         (HOME_UI / "theme/headerbar-logo-dark.png").read_bytes())
        self.assertEqual((assets / "spectranox-headerbar-logo-dark@2.png").read_bytes(),
                         (HOME_UI / "theme/headerbar-logo-dark@2.png").read_bytes())
        self.assertTrue((assets / "check.png").is_file())
        # Links between renamed names point at the new names.
        self.assertEqual(os.readlink(self.root / "usr/share/themes/Spectranox-Light/gtk-3.0/assets"), "../../Spectranox-Dark/gtk-3.0/assets")
        self.assertTrue((self.root / "usr/share/themes/Spectranox-Light/gtk-3.0/assets/check.png").is_file())
        self.assertEqual(os.readlink(self.root / "usr/share/qt5ct/colors/Spectranox-Dark.conf"), "../../qt6ct/colors/Spectranox-Dark.conf")
        self.assertTrue((self.root / "usr/share/qt5ct/colors/Spectranox-Dark.conf").exists())
        # Logos kept for after updates; the base system's wallpapers gone.
        self.assertEqual(self.text("usr/lib/spectranox-os/logos/usr/share/icons/Papirus/48x48/apps/kali-menu.svg"),
                         "<svg><!-- the build's Spectranox shield --></svg>")
        self.assertFalse((self.root / "usr/share/backgrounds/kali").exists())
        self.assertIn("Message from Spectranox", self.text("usr/share/kali-menu/install-packages"))
        xml = "etc/skel/.config/xfce4/xfconf/xfce-perchannel-xml/"
        self.assertIn('value="Spectranox-Dark"', self.text(xml + "xsettings.xml"))
        self.assertIn('value="Spectranox-Dark-xHiDPI"', self.text(xml + "xfwm4.xml"))
        cherry = self.text("etc/skel/.config/cherrytree/config.cfg")
        self.assertIn("rt_style_scheme=Spectranox-Dark", cherry)
        self.assertIn("other=SiriKali", cherry)
        self.assertIn("theme-name=Spectranox-Dark", self.text("etc/lightdm/lightdm-gtk-greeter.conf"))
        self.assertIn('("Spectranox-Dark", "Adwaita-dark")', self.text("usr/local/lib/spectranox/spectranox_os_actions.py"))
        self.assertFalse((self.root / "etc/dpkg/dpkg.cfg.d/spectranox-names").exists(),
                         "updates of the themes come in and are renamed; they are not left out")
        # Browsers.
        page = self.text("usr/share/spectranox/web/homepage.html")
        self.assertNotIn("@", page.replace("@media", ""), "every placeholder of the start page is filled")
        self.assertIn("https://example.test/docs", page, "the site's addresses come from guard.json")
        ini = self.text("usr/share/firefox-esr/distribution/distribution.ini")
        self.assertIn("about=Spectranox Security OS", ini)
        self.assertIn("item.2.link=https://example.test/docs", ini)
        pol = json.loads(self.text("usr/share/firefox-esr/distribution/policies.json"))["policies"]
        self.assertTrue(pol["DisableTelemetry"], "the base system's other policies stay")
        self.assertEqual(pol["Homepage"]["URL"], "file:///usr/share/spectranox/web/homepage.html")
        self.assertEqual(self.text("usr/lib/spectranox-os/browser/distribution.ini"), ini)
        prefs = json.loads(self.text("etc/chromium/master_preferences"))
        self.assertEqual(prefs["homepage"], "file:///usr/share/spectranox/web/homepage.html")
        self.assertEqual(prefs["distribution"]["import_bookmarks_from_file"], "/usr/share/spectranox/web/bookmarks.html")
        # Messages, with the program's mode kept.
        self.assertIn("Message from Spectranox", self.text("usr/bin/kali-deprecated"))
        self.assertIn("As per Spectranox policy", self.text("usr/sbin/update-rc.d"))
        self.assertIn("$NOTICE https://example.test/docs", self.text("usr/bin/kali-check-apt-sources"),
                      "a link to the base system's site names Spectranox's documentation (guard.json)")
        self.assertEqual((self.root / "usr/bin/kali-deprecated").stat().st_mode & 0o7777, 0o755)
        # The boot menu of an installed system.
        boot = self.root / "boot"
        self.assertEqual(os.readlink(boot / "spectranox-linux-7.2.15-amd64"), "vmlinuz-7.2.15+kali-amd64")
        self.assertEqual(os.readlink(boot / "spectranox-initrd-7.2.15-amd64"), "initrd.img-7.2.15+kali-amd64")
        diversions = subprocess.run(["dpkg-divert", "--root", str(self.root), "--list"], capture_output=True, text=True).stdout
        self.assertIn("local diversion of /etc/grub.d/10_linux to /etc/grub.d/10_linux.dpkg-base", diversions)
        self.assertIn("echo base 10_linux", self.text("etc/grub.d/10_linux.dpkg-base"), "the base script is kept, aside")
        wrapper = self.root / "etc/grub.d/10_linux"
        self.assertIn("grub-clean-entries", wrapper.read_text())
        self.assertEqual(wrapper.stat().st_mode & 0o777, 0o755)
        installed_theme = self.text("boot/grub/themes/spectranox/theme.txt")
        # GRUB cannot follow "../.." (it shows its plain menu instead): the picture is in the folder.
        self.assertIn('desktop-image: "splash.png"', installed_theme)
        self.assertNotIn("../", installed_theme)
        self.assertEqual((self.root / "boot/grub/themes/spectranox/splash.png").read_bytes(), b"png")
        self.assertIn('text = "Spectranox Security OS"\n', installed_theme,
                      "an installed system may start either way, and an update would leave a number behind")
        self.assertIn("(press any arrow key to pause)", installed_theme)
        self.assertTrue((self.root / "boot/grub/themes/spectranox/select_c.png").is_file())
        cfg = self.text("etc/default/grub.d/99-zz-spectranox-boot-menu.cfg")
        self.assertIn('GRUB_THEME="/boot/grub/themes/spectranox/theme.txt"', cfg)
        self.assertIn("--after-update", self.text("etc/apt/apt.conf.d/99spectranox-names"))
        self.assertEqual(self.text("usr/lib/spectranox-os/debrand_image.py"), IMAGE.read_text(encoding="utf-8"))

    def test_an_installed_theme_from_an_older_image_gets_its_picture(self):
        # An image made before the picture moved into the theme's folder: a run without the
        # ISO's theme (one of the older patch commands) heals it, and the check names it before.
        self.debrand()
        folder = self.root / "boot/grub/themes/spectranox"
        (folder / "splash.png").unlink()
        theme = folder / "theme.txt"
        theme.write_text(theme.read_text().replace('desktop-image: "splash.png"', 'desktop-image: "../../splash.png"'))
        self.assertIn("installed boot theme names '../../splash.png'", "\n".join(self.check()))
        res = self.run_py(self.root, HOME_UI)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertIn('desktop-image: "splash.png"', theme.read_text())
        self.assertEqual((folder / "splash.png").read_bytes(), b"png", "taken from the system's /boot/grub")
        self.assertEqual(self.check(), [])
        (folder / "select_c.png").unlink()
        self.assertIn("installed boot theme names 'select_*.png', which is not in", "\n".join(self.check()))
        # No picture anywhere: the theme drops it (GRUB then draws the menu on desktop-color)
        # rather than naming a file GRUB would stop at.
        (self.root / "boot/grub/splash.png").unlink()
        (folder / "splash.png").unlink()
        (folder / "select_c.png").write_bytes(b"select")
        theme.write_text(theme.read_text().replace('desktop-image: "splash.png"', 'desktop-image: "../../splash.png"'))
        res = self.run_py(self.root, HOME_UI)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertNotIn("desktop-image", theme.read_text())
        self.assertIn('desktop-color: "#000000"', theme.read_text())
        self.assertEqual(self.check(), [])

    def test_menu_favourites_lose_the_entries_the_menu_hides(self):
        whisker = "etc/xdg/xfce4/whiskermenu/defaults.rc"
        kicker = "etc/xdg/kicker-extra-favoritesrc"
        write(self.root / whisker, "button-icon=org.xfce.panel.whiskermenu\n"
              "favorites=exo-terminal-emulator.desktop,kali-tweaks.desktop,sub-kali-www.desktop,exploit-database.desktop\n")
        write(self.root / kicker, "[General]\nPrepend=org.kde.konsole.desktop;kali-tweaks.desktop;applications:sub-kali-www.desktop;"
              "vulnhub.desktop\nIgnoreDefaults=true\n")
        self.debrand()
        self.assertEqual((self.root / whisker).read_text(), "button-icon=org.xfce.panel.whiskermenu\n"
                         "favorites=exo-terminal-emulator.desktop,exploit-database.desktop\n")
        self.assertEqual((self.root / kicker).read_text(), "[General]\nPrepend=org.kde.konsole.desktop;vulnhub.desktop\n"
                         "IgnoreDefaults=true\n")
        self.assertEqual(self.check(), [])
        # An update that brings a hidden entry back into a list is seen.
        write(self.root / whisker, "favorites=kali-tweaks.desktop,exploit-database.desktop\n")
        self.assertIn("menu favourites /etc/xdg/xfce4/whiskermenu/defaults.rc name entries the menu hides", "\n".join(self.check()))

    def test_menu_favourites_in_every_form_a_menu_reads(self):
        # A favourite may name the entry's file (a path or a file:// link) as well as its ID, and
        # the key may be spaced or carry a KDE flag; what is not a hidden entry stays as it was.
        whisker = "etc/xdg/xfce4/whiskermenu/defaults.rc"
        kicker = "etc/xdg/kicker-extra-favoritesrc"
        write(self.root / whisker, "favorites = exo-terminal-emulator.desktop, file:///usr/share/applications/kali-tweaks.desktop,"
              "/usr/local/share/applications/sub/kali-www.desktop,exploit-database.desktop\n")
        write(self.root / kicker, "[General]\nPrepend[$e]=file:///usr/share/applications/sub/kali-www.desktop;preferred://browser;"
              "file:///usr/share/applications/kali%2Dtweaks.desktop\nPrepend = /usr/share/applications/kali-tweaks.desktop;"
              "org.kde.konsole.desktop;/opt/tools/kali-tweaks.desktop\nPrependX=kali-tweaks.desktop\n"
              "Prepend[de][$i]=applications:kali-tweaks.desktop;org.kde.dolphin.desktop\n")
        self.debrand()
        self.assertEqual(self.text(whisker), "favorites = exo-terminal-emulator.desktop,exploit-database.desktop\n")
        self.assertEqual(self.text(kicker), "[General]\nPrepend[$e]=preferred://browser\nPrepend = org.kde.konsole.desktop;"
                         "/opt/tools/kali-tweaks.desktop\nPrependX=kali-tweaks.desktop\n"
                         "Prepend[de][$i]=org.kde.dolphin.desktop\n",
                         "a file outside a menu folder and another key are not the hidden entry")
        self.assertEqual(self.check(), [])

    def test_a_linked_favourites_file_is_left_by_the_rules_and_the_check(self):
        # The rules do not write through a link, so the check does not name one either (a finding
        # nothing would clear would stop every build).
        target = write(self.tmp / "elsewhere/defaults.rc", "favorites=kali-tweaks.desktop,exploit-database.desktop\n")
        link = self.root / "etc/xdg/xfce4/whiskermenu/defaults.rc"
        link.parent.mkdir(parents=True, exist_ok=True)
        link.symlink_to(target)
        self.debrand()
        self.assertTrue(link.is_symlink())
        self.assertEqual(target.read_text(), "favorites=kali-tweaks.desktop,exploit-database.desktop\n")
        self.assertEqual(self.check(), [])

    def test_a_link_pointing_nowhere_stops_neither_the_rules_nor_the_check(self):
        # The owner's link to a program removed since, and a folder named like an entry: the
        # menu favourites step and the check skip them, as the menu's own loop does.
        self.debrand()
        over = self.root / "usr/local/share/applications"
        (over / "mine.desktop").symlink_to("/nonexistent/app.desktop")
        (over / "folder.desktop").mkdir()
        (self.root / "usr/local/share/desktop-directories/gone.directory").symlink_to("/nonexistent/gone.directory")
        whisker = self.root / "etc/xdg/xfce4/whiskermenu/defaults.rc"
        write(whisker, "favorites=kali-tweaks.desktop,exploit-database.desktop\n")
        self.assertEqual(self.check(), ["menu favourites /etc/xdg/xfce4/whiskermenu/defaults.rc name entries the menu hides"])
        res = self.run_py("--after-update", self.root, script=self.root / "usr/lib/spectranox-os/debrand_image.py")
        self.assertEqual((res.returncode, res.stderr), (0, ""))
        self.assertEqual(whisker.read_text(), "favorites=exploit-database.desktop\n")
        self.assertEqual(self.check(), [])

    def test_gsettings_defaults_follow_the_renamed_schemes(self):
        schemas = self.root / "usr/share/glib-2.0/schemas"
        write(schemas / "21_kali-themes.gschema.override",
              "[org.xfce.mousepad.preferences.view]\ncolor-scheme = 'Kali-Dark'\n\n[org.gnome.desktop.app-folders]\n"
              "folder-children=['kali-usual-applications']\n")
        stub = write(self.tmp / "compile", f"#!/bin/sh\necho compiled > \"$1/gschemas.compiled\"\n", 0o755)
        env = dict(ENV, SPECTRANOX_COMPILE_SCHEMAS=str(stub))
        res = self.run_py(self.root, HOME_UI, self.theme, env=env)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        ours = (schemas / "99_spectranox-names.gschema.override").read_text()
        self.assertIn("[org.xfce.mousepad.preferences.view]\ncolor-scheme='Spectranox-Dark'", ours)
        self.assertNotIn("app-folders", ours, "names that were not renamed are left as they are")
        self.assertTrue((schemas / "gschemas.compiled").is_file())
        (schemas / "99_spectranox-names.gschema.override").unlink()
        self.assertIn("GSettings default [org.xfce.mousepad.preferences.view] color-scheme names a renamed scheme "
                      "(no Spectranox override)", "\n".join(self.check()))

    def test_package_files_changed_in_place_are_recorded_for_the_package_patch(self):
        self.debrand()
        edited = self.text("usr/lib/spectranox-os/edited-files")
        for path in ("/usr/bin/kali-deprecated", "/usr/sbin/update-rc.d", "/usr/share/kali-menu/install-packages"):
            self.assertIn("edited  " + path + "\n", edited)
        patch = PATCH.read_text(encoding="utf-8")
        self.assertIn("sed -n 's/^edited  //p' \"${SQ}/usr/lib/spectranox-os/edited-files\"", patch)
        self.assertLess(patch.index("usr/lib/spectranox-os/edited-files"), patch.index('} | sort -u > "${KEPT}/paths.txt"'))

    def test_a_package_database_that_cannot_be_read_removes_nothing(self):
        self.debrand()
        (self.root / "var/lib/dpkg/info").rename(self.root / "var/lib/dpkg/info-away")    # dpkg-query fails
        (self.root / "var/lib/dpkg/info").write_text("not a folder")
        res = self.run_py("--after-update", self.root, script=self.root / "usr/lib/spectranox-os/debrand_image.py")
        self.assertEqual(res.returncode, 0)
        self.assertIn("what packages took away", res.stderr)
        self.assertTrue((self.root / "usr/share/themes/Spectranox-Dark/index.theme").is_file(), "nothing was taken out")
        self.assertTrue((self.root / "usr/lib/spectranox-os/logos/usr/share/icons/Papirus/48x48/apps/kali-menu.svg").is_file())

    def test_only_the_live_line_of_a_configuration_file_is_read_and_changed(self):
        # Two packages list one path: the old one with "newconffile remove-on-upgrade" first.
        import importlib.util
        spec = importlib.util.spec_from_file_location("debrand_image_under_test", IMAGE)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        status = self.root / "var/lib/dpkg/status"
        status.write_text(status.read_text() + "\nPackage: a-old\nStatus: install ok installed\nVersion: 2\nConffiles:\n"
                          " /etc/strongswan.d/sshkey.conf newconffile remove-on-upgrade\n\nPackage: b-new\n"
                          "Status: install ok installed\nVersion: 1\nConffiles:\n /etc/strongswan.d/sshkey.conf 2a454f37\n")
        root = str(self.root)
        self.assertEqual(mod.recorded_hash(root, "/etc/strongswan.d/sshkey.conf"), "2a454f37")
        self.assertEqual(mod.conffiles(root).get("/etc/strongswan.d/sshkey.conf"), "live")
        with mod.DpkgLock(root):
            mod.set_recorded_hash(root, "/etc/strongswan.d/sshkey.conf", "0123abcd")
        text = status.read_text()
        self.assertIn(" /etc/strongswan.d/sshkey.conf newconffile remove-on-upgrade\n", text, "the flagged line stays")
        self.assertIn(" /etc/strongswan.d/sshkey.conf 0123abcd\n", text)
        with self.assertRaises(RuntimeError):
            mod.set_recorded_hash(root, "/etc/strongswan.d/sshkey.conf", "ffff")   # never without dpkg's lock
        # Two instances of a Multi-Arch package, one already at a new md5: a hand-back of the
        # rules' md5 changes only the line that holds it.
        status.write_text(status.read_text() + "\nPackage: libx\nArchitecture: amd64\nStatus: install ok installed\n"
                          "Conffiles:\n /etc/libx.conf 5a54ef8d\n\nPackage: libx\nArchitecture: i386\n"
                          "Status: install ok installed\nConffiles:\n /etc/libx.conf 5f66bc07\n")
        mod._RECORDED.clear()
        with mod.DpkgLock(root):
            mod.set_recorded_hash(root, "/etc/libx.conf", "87a7971c", only="5f66bc07")
        text = status.read_text()
        self.assertIn(" /etc/libx.conf 5a54ef8d\n", text, "the instance already at its new md5 keeps it")
        self.assertIn(" /etc/libx.conf 87a7971c\n", text)

    def test_a_purged_grub_leaves_nothing_that_would_stop_its_reinstall(self):
        self.debrand()
        self.assertTrue((self.root / "etc/grub.d/10_linux.dpkg-base").is_file())
        # Purge: the package is gone from dpkg's database; its diverted script is left behind.
        status = self.root / "var/lib/dpkg/status"
        status.write_text("\n\n".join(s for s in status.read_text().split("\n\n") if "Package: grub-standin" not in s))
        (self.root / "var/lib/dpkg/info/grub-standin.list").unlink()
        res = self.run_py("--after-update", self.root, script=self.root / "usr/lib/spectranox-os/debrand_image.py")
        self.assertEqual((res.returncode, res.stderr), (0, ""))
        self.assertFalse((self.root / "etc/grub.d/10_linux.dpkg-base").exists(), "a reinstall would stop to ask about it")
        self.assertIn("grub-clean-entries", self.text("etc/grub.d/10_linux"), "the wrapper stays")
        diversions = subprocess.run(["dpkg-divert", "--root", str(self.root), "--list"], capture_output=True, text=True).stdout
        self.assertIn("local diversion of /etc/grub.d/10_linux to /etc/grub.d/10_linux.dpkg-base", diversions)

    def test_a_second_run_writes_nothing(self):
        self.debrand()
        before = snapshot(self.root, skip=("var/lib/spectranox-os/names-checked",))
        self.debrand()
        self.assertEqual(snapshot(self.root, skip=("var/lib/spectranox-os/names-checked",)), before)

    def test_tools_of_others_never_carry_the_shield(self):
        """An entry that uses the base system's menu logo (Spectranox's shield here) gets the plain
        terminal picture, at the build and again after an update; a tool's own picture stays."""
        apps = self.root / "usr/share/applications"
        write(apps / "kali-siege.desktop", "[Desktop Entry]\nType=Application\nName=siege\nIcon=kali-menu\n")
        write(apps / "kali-scapy.desktop", "[Desktop Entry]\nType=Application\nName=scapy\nIcon=kali-scapy\n")
        self.debrand()
        self.assertIn("\nIcon=utilities-terminal\n", self.text("usr/share/applications/kali-siege.desktop"))
        self.assertIn("\nIcon=kali-scapy\n", self.text("usr/share/applications/kali-scapy.desktop"))
        write(apps / "kali-newtool.desktop", "[Desktop Entry]\nType=Application\nName=newtool\nIcon=kali-menu\n")
        res = self.run_py("--after-update", self.root, script=self.root / "usr/lib/spectranox-os/debrand_image.py")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("\nIcon=utilities-terminal\n", self.text("usr/share/applications/kali-newtool.desktop"))

    def test_the_apt_hook_puts_back_what_an_update_brings(self):
        self.debrand()
        hook = self.root / "usr/lib/spectranox-os/debrand_image.py"
        # A package update: a theme under its old name, the old texts, a new menu entry, GRUB.
        write(self.root / "usr/share/themes/Kali-Dark/index.theme", "[Desktop Entry]\nName=Kali-Dark\nComment=version 2\n")
        write(self.root / "usr/share/themes/Kali-Dark/gtk-3.0/assets/check.png", b"check, version 2")
        write(self.root / "etc/lightdm/lightdm-gtk-greeter.conf", "[greeter]\ntheme-name=Kali-Dark\n")
        write(self.root / "usr/share/firefox-esr/distribution/distribution.ini", "[Global]\nid=Kali\n")
        write(self.root / "usr/bin/kali-deprecated", "#!/bin/sh\necho 'Message from Kali developers'\n", 0o755)
        write(self.root / "usr/share/applications/kali-new.desktop", "[Desktop Entry]\nType=Application\nName=Kali Something\n")
        write(self.root / "usr/lib/grub/x86_64-efi/normal.mod", grub_binary())
        write(self.root / "usr/share/icons/Papirus/48x48/apps/kali-menu.svg", "<svg>dragon</svg>")
        write(self.root / "usr/share/backgrounds/kali/kali-dragon.jpg", b"jpg")
        write(self.root / "usr/lib/grub/x86_64-efi-signed/grubx64.efi", grub_binary())
        # A file the guard signed is never written after the image is made, whatever it holds.
        signed = write(self.root / "usr/bin/spectranox-signed-tool", "#!/bin/sh\necho 'Message from Kali developers'\n", 0o755)
        write(self.root / "etc/spectranox/integrity-manifest.json", json.dumps({"files": {
            "/usr/bin/spectranox-signed-tool": "0" * 64,
            "/etc/xdg/autostart/kali-automount.desktop": "0" * 64}}))
        write(self.root / "etc/xdg/autostart/kali-automount.desktop", "[Desktop Entry]\nName=Kali automount disabler\n")
        signed_before = signed.read_bytes()
        res = self.run_py("--after-update", self.root, script=hook)
        self.assertEqual(res.returncode, 0, res.stderr)
        left = self.check()
        self.assertEqual(left, ["autostart entry kali-automount.desktop: Name=Kali automount disabler",
                                "message in /usr/bin/spectranox-signed-tool: Message from Kali developers"],
                         "only the signed files are left as the update made them")
        self.assertEqual(self.text("usr/share/icons/Papirus/48x48/apps/kali-menu.svg"),
                         "<svg><!-- the build's Spectranox shield --></svg>", "the logo is Spectranox's again")
        self.assertFalse((self.root / "usr/share/backgrounds/kali").exists())
        self.assertEqual(signed.read_bytes(), signed_before)
        self.assertFalse((self.root / "usr/share/themes/Kali-Dark").exists())
        self.assertEqual(self.text("usr/share/themes/Spectranox-Dark/index.theme"),
                         "[Desktop Entry]\nName=Spectranox-Dark\nComment=version 2\n", "the update's files are the copy now")
        self.assertIn("theme-name=Spectranox-Dark", self.text("etc/lightdm/lightdm-gtk-greeter.conf"))
        self.assertIn("about=Spectranox Security OS", self.text("usr/share/firefox-esr/distribution/distribution.ini"))
        self.assertIn("Message from Spectranox", self.text("usr/bin/kali-deprecated"))
        self.assertIn("NoDisplay=true", self.text("usr/local/share/applications/kali-new.desktop"))
        mod = (self.root / "usr/lib/grub/x86_64-efi/normal.mod").read_bytes()
        self.assertEqual(len(mod), len(grub_binary()))
        self.assertIn(GRUB_TEXT + b"2.14-5" + b"\x00" * 7 + b"tail", mod)
        self.assertEqual((self.root / "usr/lib/grub/x86_64-efi-signed/grubx64.efi").read_bytes(), grub_binary(),
                         "a signed image is left alone")

    def test_the_hook_reads_only_what_changed_since_it_last_looked(self):
        self.debrand()
        hook = self.root / "usr/lib/spectranox-os/debrand_image.py"
        stamp = self.root / "var/lib/spectranox-os/names-checked"
        self.assertTrue(stamp.is_file())
        old = write(self.root / "usr/bin/old-tool", "#!/bin/sh\necho 'Message from Kali developers'\n", 0o755)
        later = stamp.stat().st_mtime + 3600
        os.utime(stamp, (later, later))          # as if the hook had looked after this file came
        self.assertEqual(self.run_py("--after-update", self.root, script=hook).returncode, 0)
        self.assertIn("Message from Kali developers", old.read_text(), "a file older than the last look is not read again")
        stamp.unlink()                           # an installed system's first look reads everything
        self.assertEqual(self.run_py("--after-update", self.root, script=hook).returncode, 0)
        self.assertIn("Message from Spectranox", old.read_text())

    def test_the_hook_never_stops_the_package_tool_and_one_step_does_not_stop_the_others(self):
        self.debrand()
        hook = self.root / "usr/lib/spectranox-os/debrand_image.py"
        stamp = self.root / "var/lib/spectranox-os/names-checked"
        before = stamp.stat().st_mtime
        (self.root / "usr/share/applications/broken.desktop").symlink_to("/nonexistent/entry.desktop")   # skipped
        write(self.root / "usr/bin/kali-deprecated", "#!/bin/sh\necho 'Message from Kali developers'\n", 0o755)
        policies = self.root / "usr/share/firefox-esr/distribution/policies.json"
        policies.unlink()
        policies.mkdir()                                      # the browser step cannot put its file there
        res = self.run_py("--after-update", self.root, script=hook)
        self.assertEqual(res.returncode, 0)
        self.assertIn("browsers", res.stderr)
        self.assertNotIn("menu", res.stderr, "an unreadable menu entry is skipped, not a failure")
        self.assertIn("Message from Spectranox", self.text("usr/bin/kali-deprecated"), "the message step ran all the same")
        self.assertEqual(stamp.stat().st_mtime, before, "after a failed step the next run reads everything again")

    def test_new_rules_read_every_file_once(self):
        self.debrand()
        hook = self.root / "usr/lib/spectranox-os/debrand_image.py"
        stamp = self.root / "var/lib/spectranox-os/names-checked"
        old = write(self.root / "usr/bin/old-tool", "#!/bin/sh\necho 'Message from Kali developers'\n", 0o755)
        later = stamp.stat().st_mtime + 3600
        os.utime(stamp, (later, later))
        self.assertEqual(self.run_py("--after-update", self.root, script=hook).returncode, 0)
        self.assertIn("Message from Kali developers", old.read_text(), "the same rules do not read an old file again")
        stamp.write_text(re.sub(r"rules [0-9a-f]{64}", "rules " + "0" * 64, stamp.read_text()))
        os.utime(stamp, (later, later))
        self.assertEqual(self.run_py("--after-update", self.root, script=hook).returncode, 0)
        self.assertIn("Message from Spectranox", old.read_text(), "a newer debrand_image.py reads every file once")

    def test_boot_entries_are_named_by_spectranox(self):
        self.debrand()
        clean = self.root / "usr/lib/spectranox-os/grub-clean-entries"
        out = subprocess.run([sys.executable, str(clean)], input=SAMPLE_GRUB_CFG, capture_output=True, text=True,
                             env=dict(ENV, SPECTRANOX_BOOT=str(self.root / "boot")), check=True).stdout
        self.assertIn("menuentry 'Spectranox Security OS' --class spectranox", out)
        self.assertIn("submenu 'Advanced options for Spectranox Security OS' $menuentry_id_option 'gnulinux-advanced-df2efa07'", out)
        self.assertIn("menuentry 'Spectranox Security OS, Linux 7.2.15-amd64 (recovery mode)'", out)
        self.assertIn("'gnulinux-7.2.15+kali-amd64-recovery-df2efa07'", out, "the entry's id stays, for a saved default")
        self.assertIn("echo	'Loading Linux 7.2.15-amd64 ...'", out)
        self.assertIn("linux	/spectranox-linux-7.2.15-amd64 root=/dev/mapper/sxvg-root ro  quiet splash", out)
        self.assertIn("initrd	/boot/spectranox-initrd-7.2.15-amd64", out)
        shown = [l for l in out.splitlines() if l.lstrip().startswith(("menuentry", "submenu", "echo", "linux", "initrd"))]
        self.assertFalse([l for l in shown if "kali" in l.split("$menuentry_id_option")[0]], out)
        # Without the links (a system from before this rule) the entries still boot.
        empty = self.tmp / "no-links"
        empty.mkdir()
        out = subprocess.run([sys.executable, str(clean)], input=SAMPLE_GRUB_CFG, capture_output=True, text=True,
                             env=dict(ENV, SPECTRANOX_BOOT=str(empty)), check=True).stdout
        self.assertIn("linux	/vmlinuz-7.2.15+kali-amd64 root=", out)

    def wrapper(self, name, base_text):
        clean = self.root / "usr/lib/spectranox-os/grub-clean-entries"
        base = write(self.tmp / f"{name}.dpkg-base", base_text, 0o755)
        text = self.text(f"etc/grub.d/{name}").replace(f"/etc/grub.d/{name}.dpkg-base", str(base)) \
            .replace("/usr/lib/spectranox-os/grub-clean-entries", str(clean)).replace("/usr/bin/python3", sys.executable)
        return base, write(self.tmp / name, text, 0o755)

    def test_the_wrappers_run_the_base_scripts_and_clean_what_they_print(self):
        self.debrand()
        env = dict(ENV, SPECTRANOX_BOOT=str(self.root / "boot"))
        base, script = self.wrapper("10_linux", "#!/bin/sh\ncat <<'EOF'\n" + SAMPLE_GRUB_CFG + "EOF\necho \"args: $*\"\n")
        res = subprocess.run(["sh", str(script), "one", "two"], capture_output=True, text=True, env=env)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("menuentry 'Spectranox Security OS' --class", res.stdout)
        self.assertIn("args: one two", res.stdout)
        base.unlink()
        res = subprocess.run(["sh", str(script)], capture_output=True, text=True)
        self.assertEqual((res.returncode, res.stdout), (0, ""), "without the base script there are no entries to add")
        # Xen: the kernel is loaded by "module2" lines.
        _b, xen = self.wrapper("20_linux_xen", "#!/bin/sh\ncat <<'EOF'\n"
                               "menuentry 'Spectranox Security OS GNU/Linux, with Xen 4.17 and Linux 7.2.15+kali-amd64' --class xen {\n"
                               "\tmodule2\t/vmlinuz-7.2.15+kali-amd64 placeholder root=/dev/sda2 ro\n"
                               "\tmodule2\t--nounzip   /initrd.img-7.2.15+kali-amd64\n}\nEOF\n")
        out = subprocess.run(["sh", str(xen)], capture_output=True, text=True, env=env, check=True).stdout
        self.assertIn("menuentry 'Spectranox Security OS, with Xen 4.17 and Linux 7.2.15-amd64'", out)
        self.assertIn("module2\t/spectranox-linux-7.2.15-amd64 placeholder", out)
        self.assertIn("module2\t--nounzip   /spectranox-initrd-7.2.15-amd64", out)
        # os-prober: other systems' entries pass as they are; its message links to Spectranox's documentation.
        _b, prober = self.wrapper("30_os-prober", "#!/bin/sh\n"
                                  "echo 'For more details refer to: https://www.kali.org/docs/troubleshooting/dual-boot/.' >&2\n"
                                  "echo \"menuentry 'Kali GNU/Linux Rolling (on /dev/sda3)' --class gnu-linux {\"\necho '}'\nexit 0\n")
        res = subprocess.run(["sh", str(prober)], capture_output=True, text=True, env=env)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("menuentry 'Kali GNU/Linux Rolling (on /dev/sda3)'", res.stdout, "another system keeps its own name")
        self.assertIn("refer to: https://example.test/docs", res.stderr)
        self.assertNotIn("kali.org", res.stderr)
        # A failing base script still fails grub-mkconfig, with its message.
        _b, failing = self.wrapper("10_linux", "#!/bin/sh\necho 'grub-probe: error' >&2\nexit 5\n")
        res = subprocess.run(["sh", str(failing)], capture_output=True, text=True)
        self.assertEqual(res.returncode, 5)
        self.assertIn("grub-probe: error", res.stderr)

    def test_kernel_hooks_make_and_remove_the_links(self):
        self.debrand()
        boot = self.tmp / "boot"
        boot.mkdir()
        for kind in ("postinst", "postrm"):
            text = self.text(f"etc/kernel/{kind}.d/zz-spectranox-names").replace("/boot/", f"{boot}/")
            write(self.tmp / kind, text, 0o755)
        subprocess.run(["sh", str(self.tmp / "postinst"), "7.2.16+kali-amd64"], check=True)
        self.assertEqual(os.readlink(boot / "spectranox-linux-7.2.16-amd64"), "vmlinuz-7.2.16+kali-amd64")
        # A /boot that cannot hold links (FAT) does not fail the kernel's installation.
        write(self.tmp / "nolinks", "a file, not a folder")
        text = self.text("etc/kernel/postinst.d/zz-spectranox-names").replace("/boot/", f"{self.tmp}/nolinks/")
        res = subprocess.run(["sh", str(write(self.tmp / "postinst-fat", text, 0o755)), "7.2.16+kali-amd64"], capture_output=True)
        self.assertEqual(res.returncode, 0)
        self.assertEqual(os.readlink(boot / "spectranox-initrd-7.2.16-amd64"), "initrd.img-7.2.16+kali-amd64")
        subprocess.run(["sh", str(self.tmp / "postinst"), "7.2.16-amd64"], check=True)
        self.assertEqual(sorted(os.listdir(boot)), ["spectranox-initrd-7.2.16-amd64", "spectranox-linux-7.2.16-amd64"],
                         "a kernel whose number names no other system needs no link")
        for mode in ("upgrade 7.2.16-1kali2", "abort-upgrade 7.2.16-1kali1", "failed-upgrade 7.2.16-1kali1", "abort-install"):
            subprocess.run(["sh", str(self.tmp / "postrm"), "7.2.16+kali-amd64"], check=True,
                           env=dict(ENV, DEB_MAINT_PARAMS=mode))
            self.assertEqual(len(os.listdir(boot)), 2, f"the kernel is still there after postrm {mode}: so are its links")
        subprocess.run(["sh", str(self.tmp / "postrm"), "7.2.16+kali-amd64"], check=True, env=dict(ENV, DEB_MAINT_PARAMS="remove"))
        self.assertEqual(os.listdir(boot), [])

    def test_the_hook_rules_are_in_their_run_order(self):
        self.debrand()
        # The kernel hooks run before GRUB's own (zz-update-grub, grub2-common): run-parts runs
        # them in name order, so the links are there when the boot menu is made.
        for kind in ("postinst.d", "postrm.d"):
            names = sorted(os.listdir(self.root / "etc/kernel" / kind) + ["zz-update-grub"])
            ours = [n for n in names if n != "zz-update-grub"]
            self.assertEqual(len(ours), 1)
            self.assertLess(names.index(ours[0]), names.index("zz-update-grub"), kind)
        # The apt hook fails nothing and finds the script where the image keeps it.
        hook = self.text("etc/apt/apt.conf.d/99spectranox-names")
        self.assertIn("DPkg::Post-Invoke", hook)
        self.assertIn("/usr/lib/spectranox-os/debrand_image.py --after-update /", hook)
        self.assertIn("|| true", hook)


# uname as the run 15 image's kernel answers it (read from boot/vmlinuz-7.2.15+kali-amd64): the
# release names the base system's suffix, the build line its name. Options as uname takes them.
STAND_IN_UNAME = r"""#!/bin/sh
s= n= r= v= m= o=
[ $# -eq 0 ] && s=1
for a in "$@"; do
  case "$a" in
    --all) s=1 n=1 r=1 v=1 m=1 o=1 ;;
    --kernel-name) s=1 ;;
    --nodename) n=1 ;;
    --kernel-release) r=1 ;;
    --kernel-version) v=1 ;;
    --machine) m=1 ;;
    --operating-system) o=1 ;;
    -*) f=${a#-}
        while [ -n "$f" ]; do
          c=${f%"${f#?}"}; f=${f#?}
          case "$c" in
            a) s=1 n=1 r=1 v=1 m=1 o=1 ;; s) s=1 ;; n) n=1 ;; r) r=1 ;; v) v=1 ;; m) m=1 ;; o) o=1 ;;
          esac
        done ;;
  esac
done
out=
[ -n "$s" ] && out="$out Linux"
[ -n "$n" ] && out="$out spectranox"
[ -n "$r" ] && out="$out 7.2.15+kali-amd64"
[ -n "$v" ] && out="$out #1 SMP PREEMPT_DYNAMIC Kali 7.2.15-1kali1 (2026-11-03)"
[ -n "$m" ] && out="$out x86_64"
[ -n "$o" ] && out="$out GNU/Linux"
echo "${out# }"
"""
MOTD = "etc/update-motd.d/10-uname"
LOGIN_LINE = "Linux spectranox 7.2.15-amd64 x86_64\n"
LOGIN_FINDING = "login message /etc/update-motd.d/10-uname is not Spectranox's kernel line"


class DpkgSystem(unittest.TestCase):
    """A system of its own under /tmp, with real dpkg (helpers for the tests below)."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="debrand-dpkg-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.root = self.tmp / "root"
        for d in ("var/lib/dpkg/info", "var/lib/dpkg/updates", "var/lib/dpkg/triggers", "etc/dpkg/dpkg.cfg.d"):
            (self.root / d).mkdir(parents=True)
        for f in ("var/lib/dpkg/status", "var/lib/dpkg/available", "var/lib/dpkg/diversions"):
            write(self.root / f, "")
        self.theme = make_theme(self.tmp / "theme")

    def package(self, name, version, files, conffiles=(), links=(), modes=None):
        tree = self.tmp / f"{name}-{version}"
        shutil.rmtree(tree, True)          # the same version built again (a reinstall)
        for rel, text in files.items():
            write(tree / rel, text, (modes or {}).get(rel, 0o644))
        for rel, target in links:
            (tree / rel).parent.mkdir(parents=True, exist_ok=True)
            os.symlink(target, tree / rel)
        write(tree / "DEBIAN/control", f"Package: {name}\nVersion: {version}\nArchitecture: all\n"
                                       "Maintainer: Test <test@example.test>\nDescription: a stand-in\n")
        if conffiles:
            write(tree / "DEBIAN/conffiles", "".join((c if c.startswith("remove-on-upgrade ") else "/" + c) + "\n"
                                                    for c in conffiles))
        # As debhelper makes it: the md5 of every file but the configuration files.
        plain = {c.split()[-1].lstrip("/") for c in conffiles}
        write(tree / "DEBIAN/md5sums", "".join(f"{hashlib.md5((tree / rel).read_bytes()).hexdigest()}  {rel}\n"      # noqa: S324
                                               for rel in sorted(files) if rel not in plain))
        deb = self.tmp / f"{name}_{version}_all.deb"
        subprocess.run(["dpkg-deb", "--root-owner-group", "--build", str(tree), str(deb)], check=True, capture_output=True)
        return deb

    def dpkg(self, *debs, options=(), before=True):
        # The image's /etc/dpkg/dpkg.cfg.d/spectranox-before-dpkg, which dpkg --root does not read here.
        hook = self.root / "usr/lib/spectranox-os/debrand_image.py"
        if before and hook.is_file():
            pre = subprocess.run([sys.executable, str(hook), "--before-dpkg", str(self.root)], capture_output=True, text=True, env=ENV)
            self.assertEqual((pre.returncode, pre.stderr), (0, ""))
        res = subprocess.run(["dpkg", "--root", str(self.root), *options, "-i", *map(str, debs)], stdin=subprocess.DEVNULL,
                             capture_output=True, text=True, timeout=180)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        if not options:      # with --force-confold dpkg tells what it kept; it does not ask
            self.assertNotIn("Configuration file", res.stdout + res.stderr, "an update must not stop to ask")
        return res

    def themes(self, version, gtkrc, comment, conffiles=None, without_autostart=False):
        files = {"etc/gtk-2.0/gtkrc": gtkrc, "usr/share/themes/Kali-Dark/index.theme": "[Desktop Entry]\nName=Kali-Dark\n" + comment}
        if not without_autostart:
            files["etc/xdg/autostart/fix-old-genmon-config.desktop"] = (
                "[Desktop Entry]\nType=Application\nName=Update Kali's config for genmon plugin\n" + comment + "Exec=true\n")
        return self.package("themes-standin", version, files, conffiles=conffiles or
                            ("etc/gtk-2.0/gtkrc", "etc/xdg/autostart/fix-old-genmon-config.desktop"))

    def base_files(self, version, release):
        return self.package("base-files-standin", version, {
            "usr/lib/os-release": f'PRETTY_NAME="Kali GNU/Linux Rolling"\nNAME="Kali GNU/Linux"\nVERSION_ID="{release}"\n',
            "etc/issue": f"Kali GNU/Linux Rolling {release} \\n \\l\n",
        }, conffiles=("etc/issue",), links=(("etc/os-release", "../usr/lib/os-release"),))

    def check(self):
        res = subprocess.run([sys.executable, str(IMAGE), "--check", str(self.root)], capture_output=True, text=True, env=ENV)
        self.assertEqual(res.returncode, 0, res.stderr)
        return [line for line in res.stdout.splitlines() if line]

    def recorded(self, sys_path):
        inside = False
        for line in (self.root / "var/lib/dpkg/status").read_text().splitlines():
            if line.startswith("Conffiles:"):
                inside = True
            elif inside and line.startswith(" ") and line.split()[0] == sys_path:
                return line.split()[1]
            elif not line.startswith(" "):
                inside = False
        return None

    def md5(self, rel):
        return hashlib.md5((self.root / rel).read_bytes()).hexdigest()      # noqa: S324

    def motd_package(self, version, body="uname -snrvm\n"):
        """base-files' login script as the package ships it (run 15: "uname -snrvm", 0755)."""
        text = "#!/bin/sh\n" + (f"# version {version}\n" if version != "1" else "") + body
        return self.package("motd-standin", version, {MOTD: text}, conffiles=(MOTD,), modes={MOTD: 0o755})

    def login(self):
        """What a text or SSH login prints from the login scripts (pam_motd runs them with
        run-parts --lsbsysinit), on the run 15 kernel (a stand-in uname first on PATH)."""
        bin_dir = self.tmp / "stand-in-bin"
        if not (bin_dir / "uname").is_file():
            write(bin_dir / "uname", STAND_IN_UNAME, 0o755)
        env = dict(ENV, PATH=f"{bin_dir}{os.pathsep}{os.environ.get('PATH', '/usr/bin:/bin')}")
        cmd = (["run-parts", "--lsbsysinit", str(self.root / "etc/update-motd.d")] if have("run-parts")
               else ["sh", str(self.root / MOTD)])
        res = subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=60)
        self.assertEqual(res.returncode, 0, res.stderr)
        return res.stdout

    def verify(self, package):
        res = subprocess.run(["dpkg", "--root", str(self.root), "--verify", package], capture_output=True, text=True)
        return res.stdout

    def built(self):
        """Version 1 installed, and the identity files as a build makes them, then the rules."""
        self.dpkg(self.themes("1", 'gtk-theme-name="Kali-Dark"\n', ""), self.base_files("1", "2026.4"))
        self.spectranox = 'PRETTY_NAME="Spectranox Security OS 1.0"\nNAME="Spectranox Security OS"\nVERSION_ID="1.0"\n'
        write(self.root / "usr/lib/os-release", self.spectranox)
        (self.root / "etc/os-release").unlink()
        write(self.root / "etc/os-release", self.spectranox)
        write(self.root / "etc/issue", "Spectranox Security OS 1.0 \\n \\l\n")
        res = subprocess.run([sys.executable, str(IMAGE), str(self.root), str(HOME_UI), str(self.theme)],
                             capture_output=True, text=True, env=ENV)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.hook_script = self.root / "usr/lib/spectranox-os/debrand_image.py"

    def hook(self, env=None):
        res = subprocess.run([sys.executable, str(self.hook_script), "--after-update", str(self.root)],
                             capture_output=True, text=True, env=env or ENV)
        self.assertEqual((res.returncode, res.stderr), (0, ""))

    def purge(self, name):
        res = subprocess.run(["dpkg", "--root", str(self.root), "--purge", name], stdin=subprocess.DEVNULL,
                             capture_output=True, text=True, timeout=120)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)


@unittest.skipUnless(ON_LINUX and have("dpkg") and have("dpkg-deb") and os.geteuid() == 0, "needs dpkg as root (the builder)")
class PackageUpdateTests(DpkgSystem):
    """With real dpkg: once the rules have run, dpkg holds the changed configuration files
    as the versions it installed, an update of their packages goes through without a
    question (stdin closed, as in an unattended update), the hook names the themes in the
    new versions again, and the files that say which system this is stay Spectranox's."""

    def test_updates_go_through_and_the_rules_follow_them(self):
        self.built()
        self.assertEqual(self.check(), [])
        diversions = subprocess.run(["dpkg-divert", "--root", str(self.root), "--list"], capture_output=True, text=True).stdout
        self.assertNotIn("/etc/gtk-2.0/gtkrc", diversions, "a configuration file is changed where it lies")
        for line in ("local diversion of /etc/os-release to /usr/lib/spectranox-os/package-versions/etc/os-release",
                     "local diversion of /usr/lib/os-release to /usr/lib/spectranox-os/package-versions/usr/lib/os-release",
                     "local diversion of /etc/issue to /usr/lib/spectranox-os/package-versions/etc/issue"):
            self.assertIn(line, diversions)
        self.assertEqual((self.root / "etc/gtk-2.0/gtkrc").read_text(), 'gtk-theme-name="Spectranox-Dark"\n')
        self.assertEqual(self.recorded("/etc/gtk-2.0/gtkrc"), self.md5("etc/gtk-2.0/gtkrc"),
                         "dpkg holds Spectranox's version as the one it installed")
        self.assertNotIn("/etc/gtk-2.0/gtkrc", self.verify("themes-standin"))
        self.dpkg(self.themes("2", 'gtk-theme-name="Kali-Dark"\ngtk-icon-theme-name="Flat-Remix"\n', "Comment=version 2\n"),
                  self.base_files("2", "2027.1"))
        self.hook()
        self.assertEqual(self.check(), [])
        self.assertEqual((self.root / "etc/gtk-2.0/gtkrc").read_text(),
                         'gtk-theme-name="Spectranox-Dark"\ngtk-icon-theme-name="Flat-Remix"\n', "version 2, named again")
        self.assertEqual(self.recorded("/etc/gtk-2.0/gtkrc"), self.md5("etc/gtk-2.0/gtkrc"))
        auto = (self.root / "etc/xdg/autostart/fix-old-genmon-config.desktop").read_text()
        self.assertIn("Name=Update config for genmon plugin\n", auto)
        self.assertIn("Comment=version 2", auto, "what the new version brings comes through")
        self.assertEqual((self.root / "usr/share/themes/Spectranox-Dark/index.theme").read_text(),
                         "[Desktop Entry]\nName=Spectranox-Dark\nComment=version 2\n")
        self.assertFalse((self.root / "usr/share/themes/Kali-Dark").exists())
        for rel in ("usr/lib/os-release", "etc/os-release"):
            self.assertEqual((self.root / rel).read_text(), self.spectranox, rel + " stays Spectranox's")
        self.assertEqual((self.root / "etc/issue").read_text(), "Spectranox Security OS 1.0 \\n \\l\n")
        self.assertIn('VERSION_ID="2027.1"', (self.root / "usr/lib/spectranox-os/package-versions/usr/lib/os-release").read_text(),
                      "the package's new version goes aside")

    def assert_spectranox_login(self, why=""):
        self.assertEqual(self.login(), LOGIN_LINE, why)
        self.assertTrue(os.access(self.root / MOTD, os.X_OK), "it stays a script")
        self.assertEqual(self.recorded("/" + MOTD), self.md5(MOTD), "dpkg holds Spectranox's version")
        self.assertEqual(self.check(), [])

    def test_the_login_message_names_no_other_system_through_updates(self):
        # base-files' update-motd script prints the kernel's build line ("... Kali 7.2.15-1kali1 ...")
        # at a text or SSH login; the rules write Spectranox's line, and an update of the
        # package neither asks about the file nor brings the old line back.
        self.dpkg(self.motd_package("1"))
        self.assertIn("#1 SMP PREEMPT_DYNAMIC Kali 7.2.15-1kali1 (2026-11-03)", self.login(),
                      "the stand-in kernel prints what the real one prints")
        self.assertIn(LOGIN_FINDING, "\n".join(self.check()))
        self.built()
        self.assert_spectranox_login()
        pristine = hashlib.md5(b"#!/bin/sh\nuname -snrvm\n").hexdigest()      # noqa: S324
        self.assertIn(f"{self.md5(MOTD)} {pristine}  /{MOTD}\n", (self.root / "var/lib/spectranox-os/adopted").read_text(),
                      "the record keeps base-files' own md5")
        # base-files' own text put back by hand (not by dpkg, which still holds Spectranox's):
        # the check names it, as a run would write it, and the hook writes Spectranox's line.
        write(self.root / MOTD, "#!/bin/sh\nuname -snrvm\n", 0o755)
        self.assertIn(LOGIN_FINDING, "\n".join(self.check()))
        self.hook()
        self.assert_spectranox_login("after the package's own text was put back by hand")
        # A reinstall that brings the same script: dpkg puts it in place and asks nothing; the
        # hook writes Spectranox's line again.
        res = self.dpkg(self.motd_package("1"))
        self.assertIn("Installing new version of config file /" + MOTD, res.stdout + res.stderr)
        self.assertIn("uname -snrvm", (self.root / MOTD).read_text(), "until the hook runs, the package's version is there")
        self.hook()
        self.assert_spectranox_login("after an update that did not change the script")
        # An update may print the kernel some other way: it is still base-files' own version.
        for n, body in enumerate(("uname -snrvm\n", "uname -s -n -r -v -m\n", "uname --all\n", "uname -snrm\n",
                                  "printf '%s\\n' \"$(uname -n) $(uname -r)\"\n"), start=2):
            with self.subTest(body=body):
                self.dpkg(self.motd_package(str(n), body))
                self.assertIn("7.2.15+kali-amd64", self.login(), "the update's own line shows the base system")
                self.assertIn(LOGIN_FINDING, "\n".join(self.check()))
                self.hook()
                self.assert_spectranox_login(f"after an update that prints {body!r}")
        # The owner's own scripts are the owner's, also one that prints the whole kernel line:
        # nothing changes them, and the check does not name them.
        for own in ("#!/bin/sh\necho welcome\n", "#!/bin/sh\n# the owner's: the full kernel line\nuname -a\n"):
            with self.subTest(own=own):
                write(self.root / MOTD, own, 0o755)
                self.assertEqual(self.check(), [])
                self.hook()
                self.assertEqual((self.root / MOTD).read_text(), own)

    def test_a_newer_text_of_the_rules_replaces_their_earlier_one(self):
        # An update of Spectranox brings another login text: a system that holds the earlier
        # one gets the new one, dpkg holds it, and the record keeps base-files' own md5.
        self.dpkg(self.motd_package("1"))
        self.built()
        pristine = hashlib.md5(b"#!/bin/sh\nuname -snrvm\n").hexdigest()      # noqa: S324
        earlier = (self.root / MOTD).read_text()
        old = "the kernel line at login, without the base system's name."
        rules = self.hook_script.read_text(encoding="utf-8")
        self.assertEqual(rules.count(old), 1)
        self.hook_script.write_text(rules.replace(old, "the kernel line at login (newer rules)."), encoding="utf-8")

        def newer_check():
            res = subprocess.run([sys.executable, str(self.hook_script), "--check", str(self.root)],
                                 capture_output=True, text=True, env=ENV)
            self.assertEqual(res.returncode, 0, res.stderr)
            return res.stdout
        # The check of the newer rules names the script, as a run would write it; also where
        # dpkg's record of the earlier text was lost (a run hands that back first).
        self.assertIn(LOGIN_FINDING, newer_check())
        status = self.root / "var/lib/dpkg/status"
        held = status.read_text()
        self.assertEqual(held.count(self.md5(MOTD)), 1)
        status.write_text(held.replace(self.md5(MOTD), pristine))
        self.assertIn(LOGIN_FINDING, newer_check())
        self.hook()
        text = (self.root / MOTD).read_text()
        self.assertEqual(text, earlier.replace(old, "the kernel line at login (newer rules)."))
        self.assertEqual(self.login(), LOGIN_LINE)
        self.assertTrue(os.access(self.root / MOTD, os.X_OK))
        self.assertEqual(self.recorded("/" + MOTD), self.md5(MOTD))
        self.assertIn(f"{self.md5(MOTD)} {pristine}  /{MOTD}\n", (self.root / "var/lib/spectranox-os/adopted").read_text())
        self.assertEqual(newer_check(), "")
        # Then base-files changes the script: nothing is asked, and the newer text comes again.
        self.dpkg(self.motd_package("2"))
        self.hook()
        self.assertIn("(newer rules)", (self.root / MOTD).read_text())
        self.assertEqual(self.recorded("/" + MOTD), self.md5(MOTD))

    def test_a_login_script_the_owner_diverted_is_the_owners(self):
        # The owner takes the script over with a local diversion and writes their own: the rules
        # leave it, the check does not name it, and an update of base-files asks nothing (dpkg
        # puts its version under the owner's diverted name, where the rules' text went).
        self.dpkg(self.motd_package("1"))
        self.built()
        subprocess.run(["dpkg-divert", "--root", str(self.root), "--local", "--rename", "--divert", f"/{MOTD}.distrib",
                        "--add", "/" + MOTD], check=True, capture_output=True)
        own = "#!/bin/sh\n# the owner's: the full kernel line\nuname -a\n"
        write(self.root / MOTD, own, 0o755)
        self.hook()
        self.assertEqual((self.root / MOTD).read_text(), own)
        edited = self.root / "usr/lib/spectranox-os/edited-files"
        self.assertNotIn("/" + MOTD, edited.read_text() if edited.is_file() else "")
        self.assertEqual(self.check(), [])
        # The check looks where dpkg looks (the diverted name, where the rules' text went): were
        # dpkg not to hold that text as the one it installed, an update would stop to ask.
        status = self.root / "var/lib/dpkg/status"
        held = status.read_text()
        self.assertEqual(held.count(self.md5(f"{MOTD}.distrib")), 1)
        status.write_text(held.replace(self.md5(f"{MOTD}.distrib"), "0" * 32))
        self.assertIn(f"configuration file /{MOTD}: dpkg does not hold Spectranox's version as installed", "\n".join(self.check()))
        status.write_text(held)
        self.assertEqual(self.check(), [])
        self.dpkg(self.motd_package("2"))
        self.assertEqual((self.root / MOTD).read_text(), own)
        self.assertIn("# version 2", (self.root / f"{MOTD}.distrib").read_text(), "the package's version, under the diverted name")
        self.hook()
        self.assertEqual((self.root / MOTD).read_text(), own)
        self.assertEqual(self.check(), [])
        # Whose diversion is whose: the system's own (Spectranox's package-versions, the GRUB
        # wrappers', the base system's menu package) are not the owner's.
        import importlib.util
        spec = importlib.util.spec_from_file_location("debrand_image_diversions", IMAGE)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        root = str(self.root)
        for path, to in (("/usr/share/applications/zenmap.desktop", "/usr/share/applications/zenmap.desktop.disabled-by-kali-menu"),
                         ("/etc/mine.conf", "/etc/mine.conf.away")):
            subprocess.run(["dpkg-divert", "--root", root, "--local", "--no-rename", "--divert", to, "--add", path],
                           check=True, capture_output=True)
        self.assertTrue(mod.owners_diversion(root, "/" + MOTD))
        self.assertTrue(mod.owners_diversion(root, "/etc/mine.conf"))
        for not_owners in ("/etc/os-release", "/etc/issue", "/etc/grub.d/10_linux", "/usr/share/applications/zenmap.desktop",
                           "/etc/gtk-2.0/gtkrc"):
            self.assertFalse(mod.owners_diversion(root, not_owners), not_owners)

    def test_a_login_script_under_spectranox_own_diversion_is_named_as_any(self):
        # Spectranox's own diversion (package_settings.py keeps a file so: the package's version
        # goes to package-versions, the file that is read stays) is not the owner's: base-files'
        # script in place is named and written; an owner's edit of it stays the owner's.
        self.dpkg(self.motd_package("1"))
        store = "/usr/lib/spectranox-os/package-versions/" + MOTD
        write(self.root / store.lstrip("/"), (self.root / MOTD).read_text(), 0o755)
        subprocess.run(["dpkg-divert", "--root", str(self.root), "--local", "--no-rename", "--divert", store, "--add", "/" + MOTD],
                       check=True, capture_output=True)
        self.assertIn(LOGIN_FINDING, "\n".join(self.check()))
        self.built()
        self.assertEqual(self.login(), LOGIN_LINE)
        self.assertTrue(os.access(self.root / MOTD, os.X_OK))
        self.assertEqual((self.root / store.lstrip("/")).read_text(), "#!/bin/sh\nuname -snrvm\n", "the package's version stays aside")
        self.assertEqual(self.check(), [])
        self.dpkg(self.motd_package("2"))
        self.assertIn("# version 2", (self.root / store.lstrip("/")).read_text())
        self.hook()
        self.assertEqual(self.login(), LOGIN_LINE)
        own = "#!/bin/sh\necho welcome\n"
        write(self.root / MOTD, own, 0o755)
        self.hook()
        self.assertEqual((self.root / MOTD).read_text(), own)
        self.assertEqual(self.check(), [])

    def test_a_package_version_kept_under_a_diverted_name_is_left_alone(self):
        # A package that diverts another package's configuration file (the base system's theme
        # package does that for some thirty): dpkg keeps the other package's version under the
        # diverted name, where no program reads it. The rules write the file in place and leave
        # that one, so an update of its package asks nothing, and the check does not name it.
        conf = "etc/xdg/plain.conf"
        self.dpkg(self.package("plain-standin", "1", {conf: "theme=Kali-Dark\n"}, conffiles=(conf,)))
        subprocess.run(["dpkg-divert", "--root", str(self.root), "--package", "themes-standin", "--rename", "--divert",
                        f"/{conf}.original", "--add", "/" + conf], check=True, capture_output=True)
        write(self.root / conf, "theme=Kali-Dark\n# the theme package's own\n")
        self.built()
        self.assertEqual((self.root / conf).read_text(), "theme=Spectranox-Dark\n# the theme package's own\n")
        self.assertEqual((self.root / f"{conf}.original").read_text(), "theme=Kali-Dark\n")
        self.assertEqual(self.check(), [])
        self.dpkg(self.package("plain-standin", "2", {conf: "theme=Kali-Dark\n# two\n"}, conffiles=(conf,)))
        self.hook()
        self.assertEqual((self.root / f"{conf}.original").read_text(), "theme=Kali-Dark\n# two\n")
        self.assertEqual((self.root / conf).read_text(), "theme=Spectranox-Dark\n# the theme package's own\n")
        self.assertEqual(self.check(), [])

    def test_a_favourites_list_the_owner_changed_is_left_by_the_rules_and_the_check(self):
        # Where no package diverts the list, it is its package's configuration file: the rules
        # write it only over the package's version (dpkg then holds theirs). The owner's own
        # list stays, and the check does not name what the rules leave.
        kicker = "etc/xdg/kicker-extra-favoritesrc"

        def package(version, more=""):
            return self.package("menu-standin", version, {
                "usr/share/applications/kali-tweaks.desktop": "[Desktop Entry]\nType=Application\nName=Kali Tweaks\nExec=kali-tweaks\n",
                kicker: f"[General]\nPrepend=org.kde.konsole.desktop;kali-tweaks.desktop{more}\n"}, conffiles=(kicker,))
        self.dpkg(package("1"))
        self.built()
        self.assertEqual((self.root / kicker).read_text(), "[General]\nPrepend=org.kde.konsole.desktop\n")
        self.assertEqual(self.recorded("/" + kicker), self.md5(kicker), "dpkg holds Spectranox's version")
        self.assertEqual(self.check(), [])
        # An update brings the entry back: nothing is asked, and the hook takes it out again.
        self.dpkg(package("2", ";vulnhub.desktop"))
        self.assertIn("menu favourites /etc/xdg/kicker-extra-favoritesrc name entries the menu hides", "\n".join(self.check()))
        self.hook()
        self.assertEqual((self.root / kicker).read_text(), "[General]\nPrepend=org.kde.konsole.desktop;vulnhub.desktop\n")
        self.assertEqual(self.recorded("/" + kicker), self.md5(kicker))
        self.assertEqual(self.check(), [])
        # The owner's own list, with the hidden entry in it: left, and not named.
        own = "[General]\nPrepend=kali-tweaks.desktop;mine.desktop\n"
        write(self.root / kicker, own)
        self.assertEqual(self.check(), [])
        self.hook()
        self.assertEqual((self.root / kicker).read_text(), own)
        self.assertEqual(self.check(), [])

    def test_in_another_language_too(self):
        # dpkg's messages are translated; the rules read them in the C locale.
        self.built()
        self.purge("themes-standin")
        german = dict(ENV, LANG="de_DE.UTF-8", LANGUAGE="de:en", LC_ALL="de_DE.UTF-8")
        self.hook(env=german)
        self.assertFalse((self.root / "usr/share/themes/Spectranox-Dark").exists(), "the purged package's theme went")
        self.dpkg(self.themes("3", 'gtk-theme-name="Kali-Dark"\n# three\n', ""))
        self.hook(env=german)
        self.assertEqual((self.root / "etc/gtk-2.0/gtkrc").read_text(), 'gtk-theme-name="Spectranox-Dark"\n# three\n')


@unittest.skipUnless(ON_LINUX and have("dpkg") and have("dpkg-deb") and os.geteuid() == 0, "needs dpkg as root (the builder)")
class PackageLifecycleTests(DpkgSystem):
    """The same real dpkg, past the first update: a purge and a reinstall, what the owner
    does to a configuration file, a package that drops a theme or a configuration file."""

    def setUp(self):
        super().setUp()
        self.built()
        self.pristine_gtkrc = hashlib.md5(b'gtk-theme-name="Kali-Dark"\n').hexdigest()      # noqa: S324

    def test_a_purge_and_a_newer_install_go_through_without_a_question(self):
        self.purge("themes-standin")
        self.assertFalse((self.root / "etc/gtk-2.0/gtkrc").exists(), "purged: dpkg takes its configuration, as its own")
        self.hook()
        self.assertFalse((self.root / "usr/share/themes/Spectranox-Dark").exists(), "its renamed theme goes with it")
        self.dpkg(self.themes("3", 'gtk-theme-name="Kali-Dark"\n# three\n', ""))
        self.hook()
        self.assertEqual((self.root / "etc/gtk-2.0/gtkrc").read_text(), 'gtk-theme-name="Spectranox-Dark"\n# three\n')
        self.assertTrue((self.root / "usr/share/themes/Spectranox-Dark/index.theme").is_file())
        self.assertEqual(self.check(), [])

    def test_what_the_owner_does_to_a_configuration_file_is_the_owners(self):
        auto = self.root / "etc/xdg/autostart/fix-old-genmon-config.desktop"
        pristine_auto = hashlib.md5(b"[Desktop Entry]\nType=Application\nName=Update Kali's config for genmon plugin\n"
                                    b"Exec=true\n").hexdigest()      # noqa: S324
        auto.unlink()                                             # the owner switches the entry off
        gtkrc = self.root / "etc/gtk-2.0/gtkrc"
        gtkrc.write_text(gtkrc.read_text() + "# the owner's line\n")
        self.hook()
        self.assertEqual(self.recorded("/etc/xdg/autostart/fix-old-genmon-config.desktop"), pristine_auto,
                         "dpkg gets the package's own md5 back: as without these rules")
        self.assertEqual(self.recorded("/etc/gtk-2.0/gtkrc"), self.pristine_gtkrc)
        # An update that changes both: what dpkg does without these rules (here, unattended: keep the owner's).
        self.dpkg(self.themes("2", 'gtk-theme-name="Kali-Dark"\ngtk-icon-theme-name="Flat-Remix"\n', "Comment=version 2\n"),
                  options=("--force-confdef", "--force-confold"))
        self.hook()
        self.assertFalse(auto.exists(), "an entry the owner deleted is not made again")
        self.assertIn("# the owner's line", gtkrc.read_text(), "a file the owner changed is not written over")
        self.assertTrue((self.root / "etc/gtk-2.0/gtkrc.dpkg-dist").is_file(), "dpkg keeps the new version beside it")
        self.hook()
        self.assertFalse(auto.exists())

    def test_a_configuration_file_the_owner_diverted_is_the_owners(self):
        # dpkg-divert --local --rename: the rules' text goes to the diverted name, the owner writes
        # their own file (it names a theme by its old name): no rule writes it, and an update that
        # changes the package's version asks nothing (dpkg looks under the diverted name).
        gtkrc = self.root / "etc/gtk-2.0/gtkrc"
        subprocess.run(["dpkg-divert", "--root", str(self.root), "--local", "--rename", "--divert", "/etc/gtk-2.0/gtkrc.mine",
                        "--add", "/etc/gtk-2.0/gtkrc"], check=True, capture_output=True)
        own = 'gtk-theme-name="Kali-Dark"\n# the owner\'s own\n'
        gtkrc.write_text(own)
        self.hook()
        self.assertEqual(gtkrc.read_text(), own)
        self.dpkg(self.themes("2", 'gtk-theme-name="Kali-Dark"\n# two\n', ""))
        self.assertEqual(gtkrc.read_text(), own)
        self.assertEqual((self.root / "etc/gtk-2.0/gtkrc.mine").read_text(), 'gtk-theme-name="Kali-Dark"\n# two\n')
        self.hook()
        self.assertEqual(gtkrc.read_text(), own)
        # The package's version under the diverted name is dpkg's (no program reads it there): the
        # rules leave it too, so the next update asks nothing either.
        self.assertEqual((self.root / "etc/gtk-2.0/gtkrc.mine").read_text(), 'gtk-theme-name="Kali-Dark"\n# two\n')
        self.dpkg(self.themes("3", 'gtk-theme-name="Kali-Dark"\n# three\n', ""))
        self.assertEqual((self.root / "etc/gtk-2.0/gtkrc.mine").read_text(), 'gtk-theme-name="Kali-Dark"\n# three\n')
        self.assertEqual(gtkrc.read_text(), own)

    def test_the_owners_change_is_handed_back_before_dpkg_runs(self):
        # The owner edits or deletes a file, and the very next dpkg run brings the package
        # again without a change to it: nothing is asked (dpkg's pre-invoke hook ran first).
        gtkrc = self.root / "etc/gtk-2.0/gtkrc"
        gtkrc.write_text(gtkrc.read_text() + "# the owner's line\n")
        auto = self.root / "etc/xdg/autostart/fix-old-genmon-config.desktop"
        auto.unlink()
        self.dpkg(self.themes("1", 'gtk-theme-name="Kali-Dark"\n', ""))      # a reinstall: same files
        self.assertIn("# the owner's line", gtkrc.read_text())
        self.assertFalse(auto.exists())
        self.hook()
        self.assertIn("# the owner's line", gtkrc.read_text())
        self.assertFalse(auto.exists())

    def test_nothing_changes_while_dpkg_runs(self):
        import fcntl
        write(self.root / "usr/bin/kali-late", "#!/bin/sh\necho 'Message from Kali developers'\n", 0o755)
        fd = os.open(self.root / "var/lib/dpkg/lock", os.O_RDWR)
        child = subprocess.Popen([sys.executable, "-c", "import fcntl, os, sys, time; fd = os.open(sys.argv[1], os.O_RDWR); "
                                  "fcntl.lockf(fd, fcntl.LOCK_EX); print('held', flush=True); time.sleep(30)",
                                  str(self.root / "var/lib/dpkg/lock")], stdout=subprocess.PIPE, text=True)
        self.addCleanup(child.kill)
        self.addCleanup(child.stdout.close)
        self.assertEqual(child.stdout.readline().strip(), "held")
        os.close(fd)
        res = subprocess.run([sys.executable, str(self.hook_script), "--after-update", str(self.root)],
                             capture_output=True, text=True, env=ENV)
        self.assertEqual(res.returncode, 0)
        self.assertIn("dpkg is running", res.stderr)
        self.assertIn("Message from Kali developers", (self.root / "usr/bin/kali-late").read_text(), "nothing was changed")
        child.kill()
        child.wait()
        write(self.root / "var/lib/dpkg/updates/0001", "Package: x\n")          # an interrupted dpkg run's journal
        res = subprocess.run([sys.executable, str(self.hook_script), "--after-update", str(self.root)],
                             capture_output=True, text=True, env=ENV)
        self.assertIn("journal waiting", res.stderr)
        self.assertIn("Message from Kali developers", (self.root / "usr/bin/kali-late").read_text())
        (self.root / "var/lib/dpkg/updates/0001").unlink()
        self.hook()
        self.assertIn("Message from Spectranox", (self.root / "usr/bin/kali-late").read_text())

    def test_a_run_cut_off_between_its_writes_heals_at_the_next(self):
        gtkrc = self.root / "etc/gtk-2.0/gtkrc"
        # Cut off after the record and dpkg's md5, before the file: the file is the package's version.
        self.dpkg(self.themes("2", 'gtk-theme-name="Kali-Dark"\n# two\n', ""), before=False)
        pkg_md5 = self.recorded("/etc/gtk-2.0/gtkrc")
        new = hashlib.md5(b'gtk-theme-name="Spectranox-Dark"\n# two\n').hexdigest()      # noqa: S324
        adopted = self.root / "var/lib/spectranox-os/adopted"
        adopted.write_text(re.sub(r"^\S+ \S+  /etc/gtk-2.0/gtkrc$", f"{new} {pkg_md5}  /etc/gtk-2.0/gtkrc",
                                  adopted.read_text(), flags=re.M))
        status = self.root / "var/lib/dpkg/status"
        status.write_text(status.read_text().replace(f" /etc/gtk-2.0/gtkrc {pkg_md5}", f" /etc/gtk-2.0/gtkrc {new}"))
        self.hook()
        self.assertEqual(gtkrc.read_text(), 'gtk-theme-name="Spectranox-Dark"\n# two\n')
        self.assertEqual(self.recorded("/etc/gtk-2.0/gtkrc"), self.md5("etc/gtk-2.0/gtkrc"))
        self.assertEqual(self.check(), [])

    def test_a_second_rewrite_keeps_the_packages_own_md5(self):
        # A later package brings a theme the file names: the rules write the file again. The
        # owner then edits it, and an update that does not change it asks nothing.
        gtkrc = self.root / "etc/gtk-2.0/gtkrc"
        status = self.root / "var/lib/dpkg/status"
        ours_before = self.recorded("/etc/gtk-2.0/gtkrc")
        write(self.root / "usr/share/themes/Kali-Purple/index.theme", "[Desktop Entry]\nName=Kali-Purple\n")
        owned = self.root / "var/lib/dpkg/info/themes-standin.list"
        owned.write_text(owned.read_text() + "/usr/share/themes/Kali-Purple\n/usr/share/themes/Kali-Purple/index.theme\n")
        gtkrc_text = gtkrc.read_text() + 'gtk-alt-theme="Kali-Purple"\n'
        # As the rules see it: their own text, with a name in it they now rename.
        with open(gtkrc, "w") as fh:
            fh.write(gtkrc_text)
        status.write_text(status.read_text().replace(f" /etc/gtk-2.0/gtkrc {ours_before}",
                                                     f" /etc/gtk-2.0/gtkrc {self.md5('etc/gtk-2.0/gtkrc')}"))
        adopted = self.root / "var/lib/spectranox-os/adopted"
        adopted.write_text(re.sub(r"^(\S+) (\S+)  /etc/gtk-2.0/gtkrc$", lambda m: f"{self.md5('etc/gtk-2.0/gtkrc')} {m.group(2)}  /etc/gtk-2.0/gtkrc",
                                  adopted.read_text(), flags=re.M))
        self.hook()
        self.assertIn('gtk-alt-theme="Spectranox-Purple"', gtkrc.read_text())
        self.assertIn(f" {self.pristine_gtkrc}  /etc/gtk-2.0/gtkrc", adopted.read_text(), "the package's own md5 is kept")
        gtkrc.write_text(gtkrc.read_text() + "# the owner's line\n")
        self.dpkg(self.themes("1", 'gtk-theme-name="Kali-Dark"\n', ""))       # unchanged in the package
        self.assertIn("# the owner's line", gtkrc.read_text())

    def test_a_text_the_owner_puts_back_is_the_rules_again(self):
        gtkrc = self.root / "etc/gtk-2.0/gtkrc"
        ours = gtkrc.read_text()
        gtkrc.write_text(ours + "# for a moment\n")
        self.hook()
        self.assertEqual(self.recorded("/etc/gtk-2.0/gtkrc"), self.pristine_gtkrc, "the owner's: handed back")
        gtkrc.write_text(ours)                                                 # the owner undoes the edit
        self.hook()
        self.assertEqual(self.recorded("/etc/gtk-2.0/gtkrc"), self.md5("etc/gtk-2.0/gtkrc"), "the rules' again")
        self.assertNotIn("/etc/gtk-2.0/gtkrc", self.verify("themes-standin"))
        self.dpkg(self.themes("2", 'gtk-theme-name="Kali-Dark"\n# two\n', ""))
        self.hook()
        self.assertEqual(gtkrc.read_text(), 'gtk-theme-name="Spectranox-Dark"\n# two\n')

    def test_a_rewrite_cut_off_before_the_file_heals(self):
        # The record says the new text, dpkg holds its md5, the file is still the earlier text.
        gtkrc = self.root / "etc/gtk-2.0/gtkrc"
        earlier = self.md5("etc/gtk-2.0/gtkrc")
        new = hashlib.md5(b'gtk-theme-name="Spectranox-Dark"\n# never written\n').hexdigest()      # noqa: S324
        adopted = self.root / "var/lib/spectranox-os/adopted"
        adopted.write_text(re.sub(r"^\S+ (\S+)  /etc/gtk-2.0/gtkrc$", lambda m: f"{new} {m.group(1)} {earlier}  /etc/gtk-2.0/gtkrc",
                                  adopted.read_text(), flags=re.M))
        status = self.root / "var/lib/dpkg/status"
        status.write_text(status.read_text().replace(f" /etc/gtk-2.0/gtkrc {earlier}", f" /etc/gtk-2.0/gtkrc {new}"))
        self.hook()
        self.assertEqual(self.recorded("/etc/gtk-2.0/gtkrc"), earlier, "back to the text the file holds")
        self.assertNotIn("/etc/gtk-2.0/gtkrc", self.verify("themes-standin"))
        self.dpkg(self.themes("2", 'gtk-theme-name="Kali-Dark"\n# two\n', ""))
        self.hook()
        self.assertEqual(gtkrc.read_text(), 'gtk-theme-name="Spectranox-Dark"\n# two\n')

    def test_a_plain_dpkg_run_gets_the_rules_too(self):
        hook = self.text_of_hook = (self.root / "etc/dpkg/dpkg.cfg.d/spectranox-before-dpkg").read_text()
        self.assertIn("pre-invoke=", hook)
        self.assertIn('post-invoke=if [ -z "$DPKG_FRONTEND_LOCKED" ]', hook, "apt runs the rules itself; plain dpkg gets them here")
        # The line as dpkg runs it (sh -c), with the rules' path pointed at a stand-in that
        # notes each call: it runs after a plain dpkg run, and not under apt.
        line = next(l for l in hook.splitlines() if l.startswith("post-invoke="))[len("post-invoke="):]
        stand_in = self.root / "stand-in.py"
        calls = self.root / "calls.txt"
        stand_in.write_text(f"import sys\nopen({str(calls)!r}, 'a').write(' '.join(sys.argv[1:]) + '\\n')\n")
        log = self.root / "names.log"
        cmd = (line.replace("/usr/lib/spectranox-os/debrand_image.py", str(stand_in))
                   .replace("/usr/bin/python3", sys.executable).replace("/var/log/spectranox-names.log", str(log)))
        env = {k: v for k, v in os.environ.items() if k != "DPKG_FRONTEND_LOCKED"}
        subprocess.run(["sh", "-c", cmd], check=True, env=env)
        self.assertEqual(calls.read_text(), "--after-update /\n", "after a plain dpkg run")
        subprocess.run(["sh", "-c", cmd], check=True, env=dict(env, DPKG_FRONTEND_LOCKED="true"))
        self.assertEqual(calls.read_text(), "--after-update /\n", "under apt: apt's own hook runs the rules")

    def test_without_the_owners_changes_nothing_is_asked_when_only_the_package_changed(self):
        # The owner did nothing; the package changes the file: no question (stdin is closed).
        self.dpkg(self.themes("2", 'gtk-theme-name="Kali-Dark"\n# two\n', ""))
        self.hook()
        self.assertEqual((self.root / "etc/gtk-2.0/gtkrc").read_text(), 'gtk-theme-name="Spectranox-Dark"\n# two\n')

    def test_a_configuration_file_its_package_drops_goes(self):
        self.dpkg(self.package("themes-standin", "2", {
            "etc/gtk-2.0/gtkrc": 'gtk-theme-name="Kali-Dark"\n',
            "usr/share/themes/Kali-Dark/index.theme": "[Desktop Entry]\nName=Kali-Dark\n"},
            conffiles=("etc/gtk-2.0/gtkrc", "remove-on-upgrade /etc/xdg/autostart/fix-old-genmon-config.desktop")))
        self.hook()
        self.assertFalse((self.root / "etc/xdg/autostart/fix-old-genmon-config.desktop").exists(),
                         "dpkg took it out (it was as dpkg had recorded it), and nothing makes it again")
        self.assertEqual(self.check(), [])

    def test_an_unpacked_package_is_left_for_the_next_run(self):
        fresh = self.root / "etc/xdg/autostart/new-entry.desktop"
        write(fresh, "[Desktop Entry]\nType=Application\nName=Kali helper\nExec=true\n")
        write(fresh.with_name("new-entry.desktop.dpkg-new"), "[Desktop Entry]\nName=Kali helper 2\n")
        status = self.root / "var/lib/dpkg/status"
        status.write_text(status.read_text().replace(" /etc/gtk-2.0/gtkrc ",
                                                     " /etc/xdg/autostart/new-entry.desktop d41d8cd98f00b204e9800998ecf8427e\n /etc/gtk-2.0/gtkrc ", 1))
        self.hook()
        self.assertIn("Name=Kali helper\n", fresh.read_text(), "not written while its new version waits to be configured")

    def test_a_configuration_file_another_package_diverts_is_written_where_it_lies(self):
        # kali-themes diverts lightdm-gtk-greeter's settings and puts its own file in their place.
        self.dpkg(self.package("greeter-standin", "1", {"etc/lightdm/lightdm-gtk-greeter.conf": "[greeter]\ntheme-name=Adwaita\n"},
                               conffiles=("etc/lightdm/lightdm-gtk-greeter.conf",)))
        subprocess.run(["dpkg-divert", "--root", str(self.root), "--package", "themes-standin", "--rename", "--divert",
                        "/etc/lightdm/lightdm-gtk-greeter.conf.original", "--add", "/etc/lightdm/lightdm-gtk-greeter.conf"],
                       check=True, capture_output=True)
        write(self.root / "etc/lightdm/lightdm-gtk-greeter.conf", "[greeter]\ntheme-name=Kali-Dark\n")
        res = subprocess.run([sys.executable, str(IMAGE), str(self.root), str(HOME_UI), str(self.theme)],
                             capture_output=True, text=True, env=ENV)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertIn("theme-name=Spectranox-Dark", (self.root / "etc/lightdm/lightdm-gtk-greeter.conf").read_text())
        self.assertIn("theme-name=Adwaita", (self.root / "etc/lightdm/lightdm-gtk-greeter.conf.original").read_text(),
                      "the package's own file, under the diverted name, is left as it is")
        self.assertEqual(self.check(), [])

    def test_a_theme_the_owner_added_stays_the_owners(self):
        write(self.root / "usr/share/themes/Kali-Mine/index.theme", "[Desktop Entry]\nName=Kali-Mine\n")
        self.hook()
        self.dpkg(self.themes("2", 'gtk-theme-name="Kali-Dark"\n', "Comment=2\n"))
        self.hook()
        self.assertTrue((self.root / "usr/share/themes/Kali-Mine/index.theme").is_file(), "no package ships it: not touched")


def tree_lists(tree):
    lines256, lines5 = [], []
    for dp, _ds, fs in os.walk(tree):
        for f in sorted(fs):
            path = Path(dp) / f
            rel = "./" + path.relative_to(tree).as_posix()
            if rel in ("./sha256sum.txt", "./md5sum.txt"):
                continue
            data = path.read_bytes()
            lines256.append(f"{hashlib.sha256(data).hexdigest()}  {rel}")
            lines5.append(f"{hashlib.md5(data).hexdigest()}  {rel}")      # noqa: S324
    write(tree / "sha256sum.txt", "\n".join(sorted(lines256, key=lambda l: l.split("  ")[1])) + "\n")
    write(tree / "md5sum.txt", "\n".join(sorted(lines5, key=lambda l: l.split("  ")[1])) + "\n")


# The installer answer file as the base system ships it, with the account answers the build
# once added (one name and one password for every installation).
PRESEED = ("# Kali's answers\nd-i passwd/root-login boolean false\n#d-i passwd/username string kali\n"
           "d-i debian-installer/locale string en_US.UTF-8\n\n# Spectranox OS default credentials & hostname\n"
           "d-i netcfg/get_hostname string spectranox\nd-i passwd/user-fullname string Spectranox Security OS User\n"
           "d-i passwd/username string spectranox\nd-i passwd/user-password password secret1\n"
           "d-i passwd/user-password-again password secret1\n")
# The same file as debrand_iso.py leaves it: nothing more to change in it. The computer's name
# is given twice: the answer to the installer's question, and the name forced whatever the
# network says (FORCED_NAME; build-iso.sh writes both, debrand_iso.py adds the second).
FORCED_NAME = "d-i netcfg/hostname string spectranox\n"
UNFORCED_PRESEED = ("# Kali's answers\nd-i passwd/root-login boolean false\n#d-i passwd/username string kali\n"
                    "d-i debian-installer/locale string en_US.UTF-8\n\n"
                    "# Spectranox OS hostname (the installer asks for the account's name and password)\n"
                    "d-i netcfg/get_hostname string spectranox\n")
CLEAN_PRESEED = UNFORCED_PRESEED + FORCED_NAME
# The installer's network package as the run 15 medium has it, cut to what the check reads:
# the question fills in the base system's name, and the package knows a forced name.
NETCFG_TEXTS = ("Template: netcfg/get_hostname\nType: string\nDefault: kali\nDescription: Hostname:\n"
                " Please enter the hostname for this system.\n\n"
                "Template: netcfg/hostname\nType: string\nDescription: for internal use; can be preseeded\n"
                " Hostname to set for the system; ignores names provided by DHCP or DNS.\n\n"
                "Template: netcfg/invalid_hostname\nType: error\nDescription: Invalid hostname\n"
                " The name \"${hostname}\" is invalid.\n")
NETWORK_NAMES_IT = ("lets the network name the computer, and after a name it cannot use falls back to the base system's "
                    "name (no 'netcfg/hostname string <name>' answer in /preseed.cfg)")
# The installer's own texts for the line it shows while it loads a component, as in run 15.
ANNA_TEXTS = ("Template: anna/progress_title\nType: text\nDescription: Loading additional components\n\n"
              "Template: anna/progress_step_retr\nType: text\nDescription: Retrieving ${PACKAGE}\n"
              "Description-de.UTF-8: Laden von ${PACKAGE}\n\n"
              "Template: anna/progress_step_conf\nType: text\nDescription: Configuring ${PACKAGE}\n"
              "Description-de.UTF-8: Konfigurieren von ${PACKAGE}\n")


def load_module(path, name):
    import importlib.util
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod



def settled(text):
    """TEXT as debrand_iso.py leaves an answer file that needed nothing else: no network set-up
    in the installer, and the disk size check before its disk step (2026-12-31)."""
    mod = load_module(ISO, "debrand_iso_settled")
    return mod.with_boot_loader_answers(mod.with_disk_check(mod.with_no_network_setup(text)))

def initrd_member(path, name):
    """One file of an installer start file (a gzip-compressed cpio archive), or None."""
    with tempfile.TemporaryDirectory() as tmp:
        with gzip.open(path, "rb") as fh:
            subprocess.run(["cpio", "-idm", "--quiet", "--no-absolute-filenames", name], input=fh.read(), cwd=tmp,
                           capture_output=True)
        f = Path(tmp) / name
        return (f.read_bytes(), f.stat().st_mode & 0o777) if f.is_file() else None


def make_iso(tree, tmp):
    write(tree / "boot/grub/grub.cfg", "menuentry \"Live system (amd64)\" --hotkey=l {\n"
          "\tlinux\t/live/vmlinuz-7.2.15+kali-amd64 boot=live components quiet splash\n"
          "\tinitrd\t/live/initrd.img-7.2.15+kali-amd64\n}\n")
    write(tree / "isolinux/live.cfg", "label live-amd64\n\tmenu label ^Live system (amd64)\n"
          "\tlinux /live/vmlinuz-7.2.15+kali-amd64\n\tinitrd /live/initrd.img-7.2.15+kali-amd64\n"
          "\tappend boot=live components quiet splash\n")
    for name, data in (("vmlinuz", b"kernel"), ("initrd.img", b"initramfs"), ("vmlinuz-7.2.15+kali-amd64", b"kernel"),
                       ("initrd.img-7.2.15+kali-amd64", b"initramfs"), ("filesystem.squashfs", b"squashfs")):
        write(tree / "live" / name, data)
    write(tree / "EFI/boot/grubx64.efi", grub_binary())
    write(tree / "EFI/boot/bootx64.efi", b"shim without GRUB's text")
    write(tree / "boot/grub/x86_64-efi/normal.mod", grub_binary())
    write(tree / "boot/grub/x86_64-efi/ext2.mod", b"no version text here")
    if have("mformat") and have("mcopy") and have("mmd"):
        img = tree / "boot/grub/efi.img"
        subprocess.run(["mformat", "-C", "-f", "1440", "-i", str(img), "::"], check=True, capture_output=True)
        subprocess.run(["mmd", "-i", str(img), "::/EFI", "::/EFI/boot"], check=True, capture_output=True)
        write(tmp / "grubx64.efi", grub_binary())
        subprocess.run(["mcopy", "-i", str(img), str(tmp / "grubx64.efi"), "::/EFI/boot/grubx64.efi"], check=True, capture_output=True)
    for rel, gtk in (("install/gtk/initrd.gz", True), ("install/initrd.gz", False)):
        initrd = tmp / ("initrd-tree-gtk" if gtk else "initrd-tree-text")
        if gtk:
            write(initrd / "usr/share/graphics/logo_installer.png", b"the base system's banner")
        write(initrd / "etc/lsb-release", "DISTRIB_ID=Debian\n")
        write(initrd / "preseed.cfg", PRESEED)
        # The base system's own step, which finish-install names by its file name.
        write(initrd / "usr/lib/finish-install.d/14kali-finish-install", "#!/bin/sh\nin-target /kali-finish-install || true\n", 0o755)
        write(initrd / "var/lib/dpkg/info/finish-install-standin.templates",
              "Template: finish-install/progress/fallback\nType: text\nDescription: Running ${SCRIPT}...\n")
        names = subprocess.run("find . -mindepth 1 | LC_ALL=C sort", shell=True, cwd=initrd, capture_output=True, check=True).stdout
        archive = subprocess.run(["cpio", "-o", "-H", "newc", "--quiet"], input=names, cwd=initrd, capture_output=True, check=True).stdout
        write(tree / rel, gzip.compress(archive))
    write(tree / ".disk/info", 'Debian GNU/Linux 1.0 "Kali-rolling" - Snapshot amd64 LIVE/INSTALL Binary 20261220-03:55')
    tree_lists(tree)


def apply_out(tree, out):
    """What xorriso does with the maps and the removals of iso_maps."""
    for rel in (out / ".changed").read_text().split():
        shutil.copyfile(out / rel, tree / rel)
    for rel in (out / ".remove").read_text().split():
        (tree / rel).unlink()


@unittest.skipUnless(ON_LINUX and have("cpio") and have("mdir"), "needs Linux, cpio and mtools (the builder)")
class DebrandIsoTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="debrand-iso-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.tree = self.tmp / "iso"
        make_iso(self.tree, self.tmp)
        self.out = self.tmp / "out"

    def run_py(self, *args, env=None):
        return subprocess.run([sys.executable, str(ISO), *map(str, args)], capture_output=True, text=True, timeout=300,
                              env=env or ENV)

    def check(self, tree, env=None):
        res = self.run_py("--check", tree, env=env)
        self.assertEqual(res.returncode, 0, res.stderr)
        return [line for line in res.stdout.splitlines() if line]

    def debrand(self):
        res = self.run_py(self.tree, self.out, HOME_UI, "1.0")
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        return res

    def test_the_check_finds_every_kind_of_place_before(self):
        found = "\n".join(self.check(self.tree))
        for what in ("boot menu boot/grub/grub.cfg names /live/vmlinuz-7.2.15+kali-amd64",
                     "boot menu isolinux/live.cfg names /live/initrd.img-7.2.15+kali-amd64",
                     "file /live/vmlinuz-7.2.15+kali-amd64", "file /live/initrd.img-7.2.15+kali-amd64",
                     "GRUB version text with the base system's suffix in EFI/boot/grubx64.efi",
                     "GRUB version text with the base system's suffix in boot/grub/x86_64-efi/normal.mod",
                     "GRUB version text with the base system's suffix in efi.img:::/EFI/boot/grubx64.efi",
                     "the graphical installer (install/gtk/initrd.gz) shows the base system's banner",
                     "the installer (install/gtk/initrd.gz) fills in the account itself",
                     "the installer (install/initrd.gz) fills in the account itself",
                     "the installer (install/initrd.gz) lacks the check that refuses a user name the system already uses",
                     "the installer (install/gtk/initrd.gz) shows its step usr/lib/finish-install.d/14kali-finish-install as "
                     "'Running kali-finish-install...' (no text for it)",
                     "the installer (install/initrd.gz) shows its step usr/lib/finish-install.d/14kali-finish-install as "
                     "'Running kali-finish-install...' (no text for it)",
                     "the medium's label (.disk/info) names the base system"):
            self.assertIn(what, found)
        self.assertNotIn("ext2.mod", found)
        self.assertNotIn("bootx64.efi", found)
        self.assertNotIn("does not match", found, "the stand-in's lists are true to begin with")

    def test_what_changes_and_what_is_left_out(self):
        self.debrand()
        changed = (self.out / ".changed").read_text().split()
        self.assertEqual(sorted(changed), sorted([
            "boot/grub/grub.cfg", "isolinux/live.cfg", "EFI/boot/grubx64.efi", "boot/grub/x86_64-efi/normal.mod",
            "boot/grub/efi.img", "install/gtk/initrd.gz", "install/initrd.gz", ".disk/info"]))
        self.assertEqual(sorted((self.out / ".remove").read_text().split()),
                         ["live/initrd.img-7.2.15+kali-amd64", "live/vmlinuz-7.2.15+kali-amd64"])
        grub = (self.out / "boot/grub/grub.cfg").read_text()
        self.assertIn("linux\t/live/vmlinuz boot=live", grub)
        self.assertIn("initrd\t/live/initrd.img\n", grub)
        self.assertIn("linux /live/vmlinuz\n", (self.out / "isolinux/live.cfg").read_text())
        for rel in ("EFI/boot/grubx64.efi", "boot/grub/x86_64-efi/normal.mod"):
            data = (self.out / rel).read_bytes()
            self.assertEqual(len(data), len(grub_binary()), "nothing in the file moves")
            self.assertIn(GRUB_TEXT + b"2.14-5" + b"\x00" * 7 + b"tail", data)
        self.assertEqual((self.out / "boot/grub/efi.img").stat().st_size, (self.tree / "boot/grub/efi.img").stat().st_size)
        inner = self.tmp / "inner.efi"
        subprocess.run(["mcopy", "-n", "-i", str(self.out / "boot/grub/efi.img"), "::/EFI/boot/grubx64.efi", str(inner)], check=True)
        self.assertNotIn(b"+kali", inner.read_bytes())
        with gzip.open(self.out / "install/gtk/initrd.gz", "rb") as fh:
            archive = fh.read()
        listing = subprocess.run(["cpio", "-it", "--quiet"], input=archive, capture_output=True, check=True).stdout.decode()
        for name in ("logo_installer.png", "logo_installer_dark.png", "logo_debian.png", "logo_debian_dark.png", "logo_debian_purple.png"):
            self.assertIn("usr/share/graphics/" + name, listing.split())
        self.assertIn("usr/share/graphics/spectranox-installer-banner", listing.split())
        unpacked = self.tmp / "unpacked"
        unpacked.mkdir()
        subprocess.run(["cpio", "-id", "--quiet"], input=archive, cwd=unpacked, check=True)
        self.assertEqual((unpacked / "usr/share/graphics/logo_installer.png").read_bytes(),
                         (HOME_UI / "installer/logo_installer.png").read_bytes())
        self.assertTrue((unpacked / "etc/lsb-release").is_file(), "the rest of the installer stays")
        self.assertTrue((self.out / ".disk/info").read_text().startswith("Spectranox Security OS 1.0 - Live/Install amd64 "))

    def test_every_installer_asks_for_the_account(self):
        # The owner, 2026-12-23: no fixed name and password; root stays locked; a name the
        # copied system already uses is refused before the account is made.
        self.debrand()
        check = (HOME_UI / "installer/finish-install-free-user-name.sh").read_bytes().replace(b"\r\n", b"\n")
        for rel in ("install/initrd.gz", "install/gtk/initrd.gz"):
            answers = initrd_member(self.out / rel, "preseed.cfg")[0].decode()
            for gone in ("passwd/user-fullname", "passwd/username string spectranox", "passwd/user-password"):
                self.assertNotIn(gone, answers, rel)
            self.assertIn("d-i passwd/root-login boolean false\n", answers, "root stays locked")
            self.assertIn("#d-i passwd/username string kali\n", answers, "a comment stays a comment")
            self.assertIn("d-i netcfg/get_hostname string spectranox\n" + FORCED_NAME, answers,
                          "the name the build chose, and forced right after it")
            self.assertEqual(answers.count("netcfg/hostname"), 1)
            self.assertIn("# Spectranox OS hostname (the installer asks for the account's name and password)", answers)
            data, mode = initrd_member(self.out / rel, "usr/lib/finish-install.d/05spectranox-free-user-name")
            self.assertEqual(data, check)
            self.assertEqual(mode, 0o755)
            self.assertIsNotNone(initrd_member(self.out / rel, "etc/lsb-release"), "the rest of the installer stays")
        # A second run over its own output changes nothing more.
        apply_out(self.tree, self.out)
        again = self.tmp / "again"
        res = self.run_py(self.tree, again, HOME_UI, "1.0")
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertNotIn("install/initrd.gz", (again / ".changed").read_text().split())

    def test_an_installer_without_root_locked_is_named(self):
        broken = PRESEED.replace("d-i passwd/root-login boolean false\n", "")
        initrd = self.tmp / "broken-tree"
        write(initrd / "preseed.cfg", broken)
        names = subprocess.run("find . -mindepth 1 | LC_ALL=C sort", shell=True, cwd=initrd, capture_output=True, check=True).stdout
        archive = subprocess.run(["cpio", "-o", "-H", "newc", "--quiet"], input=names, cwd=initrd, capture_output=True, check=True).stdout
        write(self.tree / "install/initrd.gz", gzip.compress(archive))
        self.assertIn("the installer (install/initrd.gz) would ask for a root password", "\n".join(self.check(self.tree)))

    def test_the_user_name_check_is_a_working_installer_script(self):
        script = HOME_UI / "installer/finish-install-free-user-name.sh"
        self.assertNotIn(b"\r\n", script.read_bytes(), "LF line ends: the installer's sh reads it")
        res = subprocess.run(["sh", "-n", str(script)], capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, res.stderr)
        text = script.read_text()
        for part in ("/target/etc/passwd /target/etc/group", "passwd/username-reserved", "user-setup-ask /target",
                     "db_fset passwd/username seen false", "passwd/make-user"):
            self.assertIn(part, text)

    def start_file(self, rel, files):
        """An installer start file at REL of the stand-in ISO: {path: text or (text, mode)}."""
        tree = self.tmp / ("start-" + rel.replace("/", "-"))
        shutil.rmtree(tree, True)
        for name, data in files.items():
            text, mode = data if isinstance(data, tuple) else (data, 0o644)
            write(tree / name, text, mode)
        names = subprocess.run("find . | LC_ALL=C sort", shell=True, cwd=tree, capture_output=True, check=True).stdout
        archive = subprocess.run(["cpio", "-o", "-H", "newc", "--quiet"], input=names, cwd=tree, capture_output=True, check=True).stdout
        write(self.tree / rel, gzip.compress(archive))

    def good_start_file(self, preseed="clean"):
        """A start file as debrand_iso.py leaves it (PRESEED: the answer file, None for none)."""
        if preseed == "clean":
            preseed = CLEAN_PRESEED
        check = (HOME_UI / "installer/finish-install-free-user-name.sh").read_text()
        texts = (HOME_UI / "installer/spectranox-installer.templates").read_text()
        files = {"usr/lib/finish-install.d/05spectranox-free-user-name": (check, 0o755),
                 "usr/lib/finish-install.d/14kali-finish-install": ("#!/bin/sh\n", 0o755),
                 "var/lib/dpkg/info/spectranox-installer.templates": texts}
        if preseed is not None:
            files["preseed.cfg"] = preseed
        return files

    def test_without_one_of_its_installer_files_nothing_is_begun(self):
        # The user-name check and the texts for the steps go into every start file: when one
        # is missing the run stops with a plain message before it writes anything.
        for gone in ("installer/spectranox-installer.templates", "installer/finish-install-free-user-name.sh"):
            with self.subTest(gone=gone):
                assets = self.tmp / "assets"
                shutil.rmtree(assets, True)
                shutil.copytree(HOME_UI / "installer", assets / "installer")
                (assets / gone).unlink()
                res = self.run_py(self.tree, self.out, assets, "1.0")
                self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
                self.assertEqual(res.stderr.strip(), f"ERROR: missing in {assets}: {gone} (the installer's user-name check and the "
                                                     "texts for its steps)")
                self.assertFalse(self.out.exists(), "nothing was written")

    def test_every_installer_names_its_steps_in_plain_words(self):
        # finish-install shows "Running <the step's file name>..." for a step without a text:
        # "Running kali-finish-install..." on every installation. The installer loads every
        # templates file in /var/lib/dpkg/info when it starts.
        self.debrand()
        texts = (HOME_UI / "installer/spectranox-installer.templates").read_bytes()
        self.assertNotIn(b"\r", texts, "LF line ends")
        iso = load_module(ISO, "debrand_iso_texts")
        fields = iso.template_fields(texts.decode())
        self.assertEqual(fields["finish-install/progress/kali-finish-install"],
                         {"Type": "text", "Description": "Setting up the software sources and the new account..."})
        self.assertEqual(fields["finish-install/progress/spectranox-free-user-name"],
                         {"Type": "text", "Description": "Checking the user name..."})
        for name, field in fields.items():
            self.assertNotRegex(field["Description"], iso.BASE, name)
        for rel in ("install/initrd.gz", "install/gtk/initrd.gz"):
            self.assertEqual(initrd_member(self.out / rel, "var/lib/dpkg/info/spectranox-installer.templates"), (texts, 0o644), rel)
        apply_out(self.tree, self.out)
        self.assertNotIn("shows its step", "\n".join(self.check(self.tree)))

    def test_a_step_or_a_text_that_names_the_base_system_is_named(self):
        # Every folder whose steps the installer names, and the texts it shows itself.
        files = self.good_start_file()
        files.update({"usr/lib/live-installer.d/20kali-tweak": ("#!/bin/sh\n", 0o755),
                      "usr/lib/base-installer.d/10offsec": ("#!/bin/sh\n", 0o755),
                      "usr/lib/post-base-installer.d/30kali-post": ("#!/bin/sh\n", 0o755),
                      "usr/lib/post-base-installer.d/31kali-late": ("#!/bin/sh\n", 0o755),
                      "usr/lib/post-base-installer.d/32kali-none": ("#!/bin/sh\n", 0o755),
                      "usr/lib/finish-install.d/50backtrack-x": ("#!/bin/sh\n", 0o755),
                      "usr/lib/finish-install.d/60sirikali": ("#!/bin/sh\n", 0o755),
                      "var/lib/dpkg/info/other.templates":
                          "Template: base-installer/progress/kali-post\nType: text\nDescription: Tidying up...\n\n"
                          "Template: finish-install/progress/kali-late\nType: text\nDescription: Tidying up more...\n\n"
                          "Template: debian-installer/x/title\nType: text\nDescription: Configure Kali tools\n\n"
                          "Template: x/name\nType: string\nDefault: kali\nDescription: Name:\n Pick a name.\n\n"
                          "Template: x/other\nType: string\nDescription-id.UTF-8: sering kali\nDescription: Plain\n"})
        self.start_file("install/initrd.gz", files)
        found = "\n".join(l for l in self.check(self.tree) if l.startswith("the installer (install/initrd.gz)"))
        for what in ("shows its step usr/lib/live-installer.d/20kali-tweak as 'Running kali-tweak...'",
                     "shows its step usr/lib/base-installer.d/10offsec as 'Running offsec...'",
                     "shows its step usr/lib/post-base-installer.d/32kali-none as 'Running kali-none...'",
                     "shows its step usr/lib/finish-install.d/50backtrack-x as 'Running backtrack-x...'",
                     "the installer (install/initrd.gz) shows debian-installer/x/title (Description): Configure Kali tools",
                     "the installer (install/initrd.gz) shows x/name (Default): kali"):
            self.assertIn(what, found)
        for not_it in ("30kali-post", "31kali-late", "60sirikali", "14kali-finish-install", "05spectranox", "x/other"):
            self.assertNotIn(not_it, found)
        # Spectranox's own step without its text shows its file name too.
        files = self.good_start_file()
        files["var/lib/dpkg/info/spectranox-installer.templates"] = "Template: finish-install/progress/kali-finish-install\nType: text\nDescription: x\n"
        self.start_file("install/initrd.gz", files)
        self.assertIn("shows its step usr/lib/finish-install.d/05spectranox-free-user-name as 'Running spectranox-free-user-name...'",
                      "\n".join(self.check(self.tree)))

    def udeb(self, name, steps=(), templates=None, description="a stand-in", menu_item=None):
        """An installer package on the stand-in medium (pool-udeb), which the installer loads as it goes."""
        tree = self.tmp / ("udeb-" + name)
        shutil.rmtree(tree, True)
        for rel in steps:
            write(tree / rel, "#!/bin/sh\n", 0o755)
        write(tree / "DEBIAN/control", f"Package: {name}\nVersion: 1\nArchitecture: all\nMaintainer: Test <test@example.test>\n"
                                       + (f"Installer-Menu-Item: {menu_item}\n" if menu_item else "")
                                       + f"Description: {description}\n a longer text about Kali that no menu shows\n")
        if templates:
            write(tree / "DEBIAN/templates", templates)
        path = self.tree / "pool-udeb/main/x" / f"{name}_1_all.udeb"
        path.parent.mkdir(parents=True, exist_ok=True)
        subprocess.run(["dpkg-deb", "--root-owner-group", "--build", str(tree), str(path)], check=True, capture_output=True)
        return path

    def installer_findings(self, rel="install/initrd.gz"):
        """What the check says about one installer, without that beginning."""
        start = f"the installer ({rel}) "
        return [line[len(start):] for line in self.check(self.tree) if line.startswith(start)]

    def test_the_computers_name_is_forced_next_to_its_answer(self):
        # The installer's network program takes the answer to its hostname question only until
        # the network hands out a name, and after a name it cannot use it puts the base
        # system's name there (the word is built into the program). "d-i netcfg/hostname string
        # <name>" is the installer's own way to fix the name: debrand_iso.py adds it after the
        # answer, once, with the answer's own name. Read with the run 15 installer's programs:
        # its debconf-set-selections takes the line, and the name is still there after the
        # network package's texts are loaded.
        iso = load_module(ISO, "debrand_iso_hostname")
        asked = "d-i netcfg/get_hostname string spectranox\n"
        forced = FORCED_NAME
        cases = (
            ("as the build once left it", PRESEED, PRESEED.replace(asked, asked + forced)),
            ("nothing more to do", CLEAN_PRESEED, CLEAN_PRESEED),
            ("the answer's own name", "d-i netcfg/get_hostname string lab-7\n", "d-i netcfg/get_hostname string lab-7\nd-i netcfg/hostname string lab-7\n"),
            ("the last answer counts", asked + "d-i netcfg/get_hostname string later\n",
             asked + "d-i netcfg/get_hostname string later\nd-i netcfg/hostname string later\n"),
            ("under another owner", "netcfg netcfg/get_hostname string spectranox\n", "netcfg netcfg/get_hostname string spectranox\n" + forced),
            ("a name forced already stays", asked + "d-i netcfg/hostname string other\n", asked + "d-i netcfg/hostname string other\n"),
            ("forced before the answer", forced + asked, forced + asked),
            ("forced without a name does not count", asked + "# x\nd-i netcfg/hostname string\nd-i a/b string c\n",
             asked + "# x\nd-i netcfg/hostname string\n" + forced + "d-i a/b string c\n"),
            ("a seen mark is no answer", asked + "d-i netcfg/hostname seen true\n", asked + forced + "d-i netcfg/hostname seen true\n"),
            ("an answer in two lines", "d-i netcfg/get_hostname \\\n  string spectranox\nd-i a/b string c\n",
             "d-i netcfg/get_hostname \\\n  string spectranox\n" + forced + "d-i a/b string c\n"),
            ("CR line ends", asked.replace("\n", "\r\n") + "d-i a/b string c\r\n", (asked + forced).replace("\n", "\r\n") + "d-i a/b string c\r\n"),
            ("no line end after the answer", asked.rstrip("\n"), asked + forced),
            ("no answer to copy", "d-i passwd/root-login boolean false\n", "d-i passwd/root-login boolean false\n"),
            ("an answer without a name", "d-i netcfg/get_hostname string\n", "d-i netcfg/get_hostname string\n"),
            ("an answer the installer never reaches", "a-line-it-cannot-read\n" + asked, "a-line-it-cannot-read\n" + asked),
            ("only a comment", "#" + asked, "#" + asked),
        )
        for why, before, after in cases:
            with self.subTest(why=why):
                self.assertEqual(iso.with_forced_hostname(before), after)
                self.assertEqual(iso.with_forced_hostname(after), after, "a second run adds nothing")
                if after != before:
                    self.assertEqual(iso.last_answer(after, "netcfg/hostname")[1], iso.last_answer(after, "netcfg/get_hostname")[1],
                                     "the installer takes the forced name, and it is the answer's")
        # Through the whole run: both start files, and nothing more on a second run.
        self.debrand()
        for rel in ("install/initrd.gz", "install/gtk/initrd.gz"):
            answers = initrd_member(self.out / rel, "preseed.cfg")[0].decode()
            self.assertEqual(answers, settled(CLEAN_PRESEED), rel)
        apply_out(self.tree, self.out)
        again = self.tmp / "again"
        res = self.run_py(self.tree, again, HOME_UI, "1.0")
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertNotIn("install/initrd.gz", (again / ".changed").read_text().split())
        self.assertEqual(initrd_member(again / "install/gtk/initrd.gz", "preseed.cfg")[0].decode(), settled(CLEAN_PRESEED),
                         "the graphical one is written again for its banner: the same answers")

    @unittest.skipUnless(have("dpkg-deb"), "needs dpkg-deb")
    def test_the_installer_sets_up_no_network_so_no_domain_name_can_stop_it(self):
        """Seen on a real installation (2026-12-31): with a network the installer offers the router's
        own domain name ("hgu_lan") and then refuses it as invalid; the person is stuck there."""
        iso = load_module(ISO, "debrand_iso_network")
        plain = "d-i passwd/root-login boolean false\nd-i netcfg/get_hostname string spectranox\n"
        out = iso.with_no_network_setup(plain)
        self.assertTrue(out.startswith(plain))
        self.assertEqual(out.count("d-i netcfg/enable boolean false\n"), 1)
        self.assertEqual(iso.with_no_network_setup(out), out, "a second run adds nothing")
        self.assertEqual(iso.network_setup_faults(out), [])
        self.assertEqual(len(iso.network_setup_faults(plain)), 1)
        self.assertEqual(len(iso.network_setup_faults(plain + "d-i netcfg/enable boolean true\n")), 1)
        self.assertEqual(len(iso.network_setup_faults("#d-i netcfg/enable boolean false\n")), 1, "a comment is no answer")
        # an answer that is there is left alone, whatever it says; other line ends are kept
        said = plain + "d-i netcfg/enable boolean true\n"
        self.assertEqual(iso.with_no_network_setup(said), said)
        crlf = iso.with_no_network_setup(plain.replace("\n", "\r\n"))
        self.assertNotIn("\n", crlf.replace("\r\n", ""))
        self.assertTrue(iso.with_no_network_setup("d-i a/b string c").endswith("d-i netcfg/enable boolean false\n"))
        for line in out.splitlines():
            self.assertNotRegex(line, r"(?i)kali|debian")

    def test_a_bios_installation_is_not_asked_where_the_boot_loader_goes(self):
        """Seen on a real installation (2026-12-31): the question comes with "Enter device manually"
        chosen; Continue then asks for a device name."""
        iso = load_module(ISO, "debrand_iso_boot_loader")
        plain = "d-i passwd/root-login boolean false\n"
        out = iso.with_boot_loader_answers(plain)
        self.assertTrue(out.startswith(plain))
        self.assertIn("d-i grub-installer/only_debian boolean true\n", out)
        self.assertTrue(out.endswith("d-i grub-installer/bootdev string default\n"))
        self.assertNotIn("with_other_os", out, "a computer with another system on it is still asked")
        self.assertEqual(iso.with_boot_loader_answers(out), out, "a second run adds nothing")
        for own in ("d-i grub-installer/bootdev string /dev/vda\n", "d-i grub-installer/only_debian boolean false\n"):
            self.assertEqual(iso.with_boot_loader_answers(plain + own), plain + own, "an answer that is there is left alone")
        self.assertEqual(iso.last_answer(out, "grub-installer/bootdev")[1], "default")

    def test_the_installer_says_before_the_disk_step_that_the_disk_is_too_small(self):
        """Seen on a real installation (2026-12-31): on a 25 GB disk the installer copies for 13 minutes
        and then only says "An installation step failed"."""
        iso = load_module(ISO, "debrand_iso_disk")
        plain = "d-i passwd/root-login boolean false\n"
        out = iso.with_disk_check(plain)
        self.assertTrue(out.endswith("d-i partman/early_command string /usr/lib/spectranox/disk-size-check\n"))
        self.assertEqual(iso.with_disk_check(out), out, "a second run adds nothing")
        own = plain + "d-i partman/early_command string something-else\n"
        self.assertEqual(iso.with_disk_check(own), own, "a command that is there is left alone")
        script = HOME_UI / "installer/disk-size-check.sh"
        texts = (HOME_UI / "installer/spectranox-installer.templates").read_text(encoding="utf-8")
        self.assertIn("Template: spectranox/disk-too-small\nType: error\n", texts)
        self.assertIn("${HAVE} GB", texts)
        self.assertIn("at least 40 GB", texts)
        if os.name != "posix" or not shutil.which("sh"):
            self.skipTest("needs sh")
        self.assertEqual(subprocess.run(["sh", "-n", str(script)], capture_output=True).returncode, 0)

        def largest(disks):
            root = Path(tempfile.mkdtemp(prefix="sx-disks-"))
            self.addCleanup(shutil.rmtree, root, True)
            for name, (gib, removable, ro) in disks.items():
                (root / name).mkdir()
                (root / name / "size").write_text(str(int(gib * 2097152)) + "\n")
                (root / name / "removable").write_text(removable + "\n")
                (root / name / "ro").write_text(ro + "\n")
            r = subprocess.run(["sh", str(script)], capture_output=True, text=True, timeout=20,
                               env=dict(os.environ, SPECTRANOX_SYS_BLOCK=str(root), SPECTRANOX_DISK_CHECK_PRINT="1"))
            self.assertEqual(r.returncode, 0, r.stderr)
            return r.stdout.split()

        self.assertEqual(largest({"sda": (25, "0", "0"), "sr0": (13, "1", "0"), "loop0": (11, "0", "1")}), ["25", "small"])
        self.assertEqual(largest({"sda": (50, "0", "0"), "sr0": (13, "1", "0")}), ["50"])
        self.assertEqual(largest({"nvme0n1": (476, "0", "0"), "sdb": (14, "1", "0")}), ["476"])     # a USB stick is not counted
        self.assertEqual(largest({"sda": (37.2, "0", "0")}), ["37"])                                  # sold as "40 GB": enough
        self.assertEqual(largest({"sda": (35.9, "0", "0")}), ["35", "small"])
        self.assertEqual(largest({"vda": (20, "0", "0"), "vdb": (60, "0", "0")}), ["60"])
        self.assertEqual(largest({"sr0": (13, "1", "0")}), ["0"])                                     # no disk: says nothing

    def test_a_computer_name_left_to_the_network_is_named(self):
        # The check, for an installer that has the network program (on the medium, as in run
        # 15, or in the start file itself): without a forced name it names the fault.
        self.udeb("netcfg", templates=NETCFG_TEXTS)
        self.start_file("install/initrd.gz", self.good_start_file())
        self.assertEqual(self.installer_findings(), [], "as debrand_iso.py leaves it")
        for why, preseed in (("no forced name", UNFORCED_PRESEED),
                             ("forced without a name", UNFORCED_PRESEED + "d-i netcfg/hostname string\n"),
                             ("only its seen mark", UNFORCED_PRESEED + "d-i netcfg/hostname seen true\n"),
                             ("a later answer takes the name away", CLEAN_PRESEED + "d-i netcfg/hostname string \n"),
                             ("only in a comment", UNFORCED_PRESEED + "#" + FORCED_NAME)):
            with self.subTest(why=why):
                self.start_file("install/initrd.gz", self.good_start_file(preseed))
                self.assertEqual(self.installer_findings(), [NETWORK_NAMES_IT])
        # A forced name the installer never reaches does not count (it stops at the line before).
        self.start_file("install/initrd.gz", self.good_start_file(UNFORCED_PRESEED + "a-line-it-cannot-read\n" + FORCED_NAME))
        self.assertIn(NETWORK_NAMES_IT, self.installer_findings())
        # debrand_iso.py mends it, in a start file that lacks nothing else.
        self.start_file("install/initrd.gz", self.good_start_file(UNFORCED_PRESEED))
        self.debrand()
        self.assertIn("install/initrd.gz", (self.out / ".changed").read_text().split())
        apply_out(self.tree, self.out)
        self.assertEqual(self.installer_findings(), [])
        self.assertEqual(initrd_member(self.tree / "install/initrd.gz", "preseed.cfg")[0].decode(), settled(CLEAN_PRESEED))
        # The network program in the start file itself.
        shutil.rmtree(self.tree / "pool-udeb")
        files = self.good_start_file(UNFORCED_PRESEED)
        files["var/lib/dpkg/info/netcfg.templates"] = NETCFG_TEXTS
        self.start_file("install/initrd.gz", files)
        self.assertEqual(self.installer_findings(), [NETWORK_NAMES_IT])
        files["preseed.cfg"] = CLEAN_PRESEED
        self.start_file("install/initrd.gz", files)
        self.assertEqual(self.installer_findings(), [])
        # An installer without the network program has nothing to force.
        self.start_file("install/initrd.gz", self.good_start_file(UNFORCED_PRESEED))
        self.assertEqual(self.installer_findings(), [])

    @unittest.skipUnless(have("dpkg-deb"), "needs dpkg-deb")
    def test_the_line_for_a_component_being_loaded_names_no_package(self):
        # While the installer loads its components it shows "Retrieving <package>" and
        # "Configuring <package>"; on the run 15 medium 33 of those packages carry the base
        # system's name. Spectranox's texts file, which the installer reads after its own,
        # gives both lines one plain text (seen with the run 15 installer's programs: "Loading
        # a component..." in every language).
        iso = load_module(ISO, "debrand_iso_loading")
        ours = (HOME_UI / "installer/spectranox-installer.templates").read_text()
        fields = iso.template_fields(ours)
        for name in ("anna/progress_step_retr", "anna/progress_step_conf"):
            self.assertEqual(fields[name], {"Type": "text", "Description": "Loading a component..."})
        self.assertEqual(iso.LOADING, ("anna/progress_step_retr", "anna/progress_step_conf"))
        without = ours[:ours.index("Template: anna/")]
        self.assertIn("spectranox-free-user-name", without)
        for name in ("nic-modules-7.2.15+kali-amd64-di", "kali-archive-keyring-udeb", "plain-udeb", "sirikali-udeb"):
            self.udeb(name)
        retr = ("shows 'Retrieving ${PACKAGE}' for each component it loads (anna/progress_step_retr), and 2 of those on the "
                "medium carry the base system's name (the first: kali-archive-keyring-udeb)")
        conf = ("shows 'Configuring ${PACKAGE}' for each component it loads (anna/progress_step_conf), and 2 of those on the "
                "medium carry the base system's name (the first: kali-archive-keyring-udeb)")

        def start(texts, **more):
            files = self.good_start_file()
            files["var/lib/dpkg/info/anna.templates"] = ANNA_TEXTS
            files["var/lib/dpkg/info/spectranox-installer.templates"] = texts
            files.update(more)
            self.start_file("install/initrd.gz", files)
            return self.installer_findings()

        self.assertEqual(start(ours), [], "Spectranox's texts stand in")
        self.assertEqual(start(without), [retr, conf], "without them the package names show")
        self.assertEqual(start(ours.replace("Template: anna/progress_step_conf", "Template: anna/other")), [conf])
        # Texts read after Spectranox's own would win again (the installer reads them by name).
        self.assertEqual(start(ours, **{"var/lib/dpkg/info/zz-late.templates": ANNA_TEXTS}), [retr, conf])
        # debrand_iso.py puts the texts in.
        start(without)
        self.debrand()
        apply_out(self.tree, self.out)
        self.assertEqual(self.installer_findings(), [])
        self.assertEqual(initrd_member(self.tree / "install/initrd.gz", "var/lib/dpkg/info/spectranox-installer.templates"),
                         (ours.encode(), 0o644))
        # Nothing to name when no package on the medium carries the name.
        for name in ("nic-modules-7.2.15+kali-amd64-di", "kali-archive-keyring-udeb"):
            (self.tree / "pool-udeb/main/x" / f"{name}_1_all.udeb").unlink()
        self.assertEqual(start(without), [])

    @unittest.skipUnless(have("dpkg-deb"), "needs dpkg-deb")
    def test_a_step_of_an_installer_package_on_the_medium_is_named_too(self):
        # The installer loads its other packages from the medium (pool-udeb) as it goes.
        first = self.udeb("extra-udeb", steps=("usr/lib/finish-install.d/70kali-extra",))
        self.debrand()
        apply_out(self.tree, self.out)
        found = "\n".join(self.check(self.tree))
        for rel in ("install/initrd.gz", "install/gtk/initrd.gz"):
            self.assertIn(f"the installer ({rel}) shows its step usr/lib/finish-install.d/70kali-extra (from extra-udeb_1_all.udeb) "
                          "as 'Running kali-extra...'", found)
        first.unlink()
        self.udeb("extra2-udeb", steps=("usr/lib/finish-install.d/70kali-extra",),
                  templates="Template: finish-install/progress/kali-extra\nType: text\nDescription: Adding more...\n")
        self.assertNotIn("kali-extra", "\n".join(self.check(self.tree)), "its own text")

    @unittest.skipUnless(have("dpkg-deb"), "needs dpkg-deb")
    def test_texts_of_the_packages_on_the_medium_are_named_too(self):
        # The run 15 medium: the network package's hostname question would fill in "kali"
        # (netcfg/get_hostname, Default: kali). The answer file answers that question, so the
        # installer never shows it; without that answer it would.
        self.udeb("net-udeb", templates=(
            "Template: net/hostname\nType: string\nDefault: kali\nDescription: Hostname:\n Please enter the hostname.\n\n"
            "Template: net/title\nType: text\nDescription: Configure the network\n It is the Kali way.\n\n"
            "Template: net/mirror\nType: select\nChoices: plain, OffSec mirror\nDescription: Pick one:\n\n"
            "Template: net/domain\nType: string\nDefault: plain\nDescription: Domain:\n"
            "Description-id.UTF-8: Nama domain:\n Ini sering kali merupakan sesuatu.\n"))
        answered = CLEAN_PRESEED + "d-i net/hostname string spectranox\n"
        self.start_file("install/initrd.gz", self.good_start_file(answered))
        found = self.installer_findings()
        self.assertEqual(found, ["shows net/mirror (Choices) (from net-udeb_1_all.udeb): plain, OffSec mirror",
                                 "shows net/title (Description) (from net-udeb_1_all.udeb): It is the Kali way."])
        named = "shows net/hostname (Default) (from net-udeb_1_all.udeb): kali"
        for why, preseed in (("no answer", CLEAN_PRESEED),
                             ("only its seen mark", CLEAN_PRESEED + "d-i net/hostname seen true\n"),
                             ("an answer the installer never reaches", CLEAN_PRESEED + "a-line-it-cannot-read\nd-i net/hostname string spectranox\n")):
            with self.subTest(why=why):
                self.start_file("install/initrd.gz", self.good_start_file(preseed))
                self.assertIn(named, self.installer_findings())
        # The same in the installer's own texts: what a question fills in is shown unless answered.
        files = self.good_start_file(answered)
        files["var/lib/dpkg/info/own.templates"] = "Template: net/hostname\nType: string\nDefault: kali\nDescription: Hostname:\n"
        self.start_file("install/initrd.gz", files)
        self.assertNotIn("net/hostname", "\n".join(self.installer_findings()))
        files["preseed.cfg"] = CLEAN_PRESEED
        self.start_file("install/initrd.gz", files)
        self.assertIn("shows net/hostname (Default): kali", self.installer_findings())

    @unittest.skipUnless(have("dpkg-deb"), "needs dpkg-deb")
    def test_a_main_menu_item_named_after_the_base_system_is_named(self):
        # The main menu lists a package that has a menu item by its title text, and without one
        # by the package's own short description.
        self.udeb("menu-udeb", description="Set up Kali extras", menu_item="5000")
        self.udeb("titled-udeb", description="Kali things", menu_item="5100",
                  templates="Template: debian-installer/titled-udeb/title\nType: text\nDescription: Set up extras\n")
        self.udeb("titled-elsewhere-udeb", description="Kali again", menu_item="5200")
        self.udeb("texts-udeb", description="texts", templates=(
            "Template: debian-installer/titled-elsewhere-udeb/title\nType: text\nDescription: More extras\n\n"
            "Template: debian-installer/kali-titled-udeb/title\nType: text\nDescription: Set up Kali now\n"))
        self.udeb("kali-titled-udeb", description="plain words", menu_item="5300")
        self.udeb("kali-keyring-udeb", description="Certificates of the Kali archive")      # no menu item: never listed
        files = self.good_start_file()
        files["var/lib/dpkg/status"] = ("Package: start-item\nStatus: install ok unpacked\nInstaller-Menu-Item: 100\n"
                                        "Description: Kali start\n and a longer text\n\n"
                                        "Package: start-plain\nStatus: install ok unpacked\nDescription: Kali, but no menu item\n\n"
                                        "Package: start-titled\nStatus: install ok unpacked\nInstaller-Menu-Item: 200\n"
                                        "Description: Kali, with a title\n")
        files["var/lib/dpkg/info/own.templates"] = "Template: debian-installer/start-titled/title\nType: text\nDescription: A plain title\n"
        self.start_file("install/initrd.gz", files)
        self.assertEqual(self.installer_findings(), [
            "lists start-item in its main menu as 'Kali start'",
            "lists menu-udeb (from menu-udeb_1_all.udeb) in its main menu as 'Set up Kali extras'",
            "shows debian-installer/kali-titled-udeb/title (Description) (from texts-udeb_1_all.udeb): Set up Kali now"])

    def test_packages_on_the_medium_that_cannot_be_read_are_named(self):
        # What cannot be read cannot be checked: the check says so rather than say nothing.
        broken = write(self.tree / "pool-udeb/main/x/broken_1_all.udeb", b"not a package")
        self.start_file("install/initrd.gz", self.good_start_file())
        cannot = "the installer's package pool-udeb/main/x/broken_1_all.udeb cannot be read: its steps, texts and menu item are not checked"
        if have("dpkg-deb"):
            self.assertIn(cannot, self.check(self.tree))
        # Without dpkg-deb (only the tools the rest of the check needs are there).
        tools = self.tmp / "tools"
        tools.mkdir()
        for tool in ("cpio", "mdir", "mcopy", "gzip"):
            if shutil.which(tool):
                os.symlink(shutil.which(tool), tools / tool)
        found = self.check(self.tree, env=dict(ENV, PATH=str(tools)))
        self.assertIn("the installer's packages on the medium (pool-udeb) cannot be read here (no dpkg-deb): their steps, "
                      "texts and menu items are not checked", found)
        broken.unlink()
        self.assertEqual([l for l in self.check(self.tree, env=dict(ENV, PATH=str(tools))) if "cannot be read" in l], [],
                         "a medium without such packages needs no dpkg-deb")

    def test_account_answers_under_any_owner_or_over_several_lines_are_taken_out(self):
        # The installer takes an answer whatever its first word is, joins a line that ends in a
        # backslash with the next, and reads an indented "#" line as an answer too.
        extra = ("passwd passwd/username string alice\n"
                 "user-setup-udeb passwd/user-password password s3cret\n"
                 "  #d-i passwd/user-fullname string Indented Comment\n"
                 "d-i passwd/user-password-again \\\n"
                 "#a comment between the two lines\n"
                 "    password s3cret\n"
                 "d-i\tpasswd/user-password-crypted\tpassword $6$abc\n"
                 "d-i passwd/username seen true\n"
                 "#d-i passwd/user-fullname string a comment stays\n"
                 "d-i passwd/user-default-groups string audio\n")
        for line in ("passwd passwd/username string alice\n", "  #d-i passwd/user-fullname string Indented Comment\n",
                     "user-setup-udeb\tpasswd/user-password-crypted\tpassword $6$abc\n",
                     "d-i passwd/user-password-again \\\n    password s3cret\n"):
            with self.subTest(line=line):
                self.start_file("install/initrd.gz", self.good_start_file(CLEAN_PRESEED + line))
                self.assertEqual(self.installer_findings(), ["fills in the account itself (passwd/ answers in /preseed.cfg)"])
        files = self.good_start_file(PRESEED + extra)
        self.start_file("install/initrd.gz", files)
        self.assertIn("the installer (install/initrd.gz) fills in the account itself", "\n".join(self.check(self.tree)))
        self.debrand()
        answers = initrd_member(self.out / "install/initrd.gz", "preseed.cfg")[0].decode()
        for gone in ("alice", "s3cret", "Indented Comment", "$6$abc", "passwd/user-password-again", "passwd/username seen",
                     "string spectranox\nd-i passwd/user", "Spectranox Security OS User"):
            self.assertNotIn(gone, answers)
        for kept in ("#a comment between the two lines\n", "#d-i passwd/user-fullname string a comment stays\n",
                     "#d-i passwd/username string kali\n", "d-i passwd/user-default-groups string audio\n",
                     "d-i passwd/root-login boolean false\n", "d-i netcfg/get_hostname string spectranox\n"):
            self.assertIn(kept, answers)
        iso = load_module(ISO, "debrand_iso_answers")
        self.assertEqual([q for _n, _o, q, _t, _v in iso.answers(answers) if q.startswith("passwd/user")], ["passwd/user-default-groups"])
        apply_out(self.tree, self.out)
        self.assertNotIn("fills in the account", "\n".join(self.check(self.tree)))

    def test_an_answer_file_that_leaves_root_open_or_is_missing_is_named(self):
        # root stays locked only when the last answer to passwd/root-login that the installer
        # takes is exactly "false", and nothing marks it unseen again (the expert install would
        # then ask). Each case is as the run 15 installer's own programs read such a file
        # (its debconf-set-selections and cdebconf, tried in a scratch root of the start file).
        ROOT_PASSWORD = "would ask for a root password (no 'passwd/root-login boolean false' as its last answer)"
        ASKS = "would ask whether to allow a root login (passwd/root-login is marked unseen after its answer)"
        LOCKED = "d-i passwd/root-login boolean false\n"
        lines = PRESEED.count("\n")

        def cannot_read(n):
            return (f"cannot read line {n} of its answer file (/preseed.cfg): it stops there with an error and takes none of "
                    "the answers after that line")
        cases = (
            ("no answer file", None, ["has no answer file (/preseed.cfg): nothing locks root, and it would ask for a root password"]),
            ("as the build leaves it", PRESEED, []),
            ("a later answer wins", PRESEED + "d-i passwd/root-login boolean true\n", [ROOT_PASSWORD]),
            ("under another owner too", PRESEED + "user-setup-udeb passwd/root-login boolean true\n", [ROOT_PASSWORD]),
            ("false, last", PRESEED.replace(LOCKED, "") + LOCKED, []),
            ("only the word false", PRESEED.replace(LOCKED, "d-i passwd/root-login boolean FALSE\n"), [ROOT_PASSWORD]),
            ("more than false", PRESEED.replace(LOCKED, "d-i passwd/root-login boolean false now\n"), [ROOT_PASSWORD]),
            ("no value", PRESEED.replace(LOCKED, "d-i passwd/root-login boolean\n"), [ROOT_PASSWORD]),
            ("whatever the type says", PRESEED.replace(LOCKED, "d-i passwd/root-login string false\n"), []),
            ("blanks at the end do not count", PRESEED.replace(LOCKED, "d-i passwd/root-login boolean false \t\n"), []),
            ("nor blanks before and between", PRESEED.replace(LOCKED, "  d-i\tpasswd/root-login   boolean    false\n"), []),
            ("nor CRs", PRESEED.replace("\n", "\r\n"), []),
            ("the answer goes on in the next line", PRESEED.replace(LOCKED, "d-i passwd/root-login boolean false\\\n"), [ROOT_PASSWORD]),
            ("an answer in two lines", PRESEED.replace(LOCKED, "d-i passwd/root-login \\\n  boolean false\n"), []),
            ("marked unseen", PRESEED + "d-i passwd/root-login seen false\n", [ASKS]),
            ("only the word true marks it seen", PRESEED + "d-i passwd/root-login seen yes\n", [ASKS]),
            ("marked seen", PRESEED + "d-i passwd/root-login seen true \n", []),
            ("a seen line goes by its first word", PRESEED + "d-i passwd/root-login seen true and more\n", []),
            ("a seen line without a word changes nothing", PRESEED + "d-i passwd/root-login seen false\nd-i passwd/root-login seen\n", [ASKS]),
            ("an answer marks it seen again", PRESEED + "d-i passwd/root-login seen false\n" + LOCKED, []),
            ("a line it cannot read, before the answer", "a-line-without-a-blank\n" + PRESEED, [cannot_read(1), ROOT_PASSWORD]),
            ("a line it cannot read, after the answer", PRESEED + "d-i passwd/root-login\n", [cannot_read(lines + 1)]),
            ("a question without a type", PRESEED + "d-i passwd/root-login   \n", [cannot_read(lines + 1)]),
        )
        for why, preseed, findings in cases:
            with self.subTest(why=why):
                self.start_file("install/initrd.gz", self.good_start_file(preseed))
                self.assertEqual([l for l in self.installer_findings() if "fills in the account" not in l], findings)

    def test_an_answer_file_the_installer_cannot_read_is_named_and_still_cleaned(self):
        # The installer stops at a line it cannot read: it shows an error when it starts and
        # takes no answer after that line. Account answers there are taken out all the same
        # (they would count as soon as the line is mended); the line itself is not guessed at.
        preseed = CLEAN_PRESEED + "this-line-has-no-blank\nd-i passwd/username string late\nd-i passwd/user-password password late1\n"
        self.start_file("install/initrd.gz", self.good_start_file(preseed))
        n = CLEAN_PRESEED.count("\n") + 1
        named = (f"cannot read line {n} of its answer file (/preseed.cfg): it stops there with an error and takes none of the "
                 "answers after that line")
        self.assertEqual(self.installer_findings(), [named, "fills in the account itself (passwd/ answers in /preseed.cfg)"])
        self.debrand()
        self.assertEqual(initrd_member(self.out / "install/initrd.gz", "preseed.cfg")[0].decode(),
                         settled(CLEAN_PRESEED + "this-line-has-no-blank\n"))
        apply_out(self.tree, self.out)
        self.assertEqual(self.installer_findings(), [named])

    def test_a_name_check_without_run_permission_is_mended(self):
        # A start file that holds the check with the right text but at 0644: the installer would
        # not run it, so the start file is written again.
        files = self.good_start_file()
        files["usr/lib/finish-install.d/05spectranox-free-user-name"] = (files["usr/lib/finish-install.d/05spectranox-free-user-name"][0], 0o644)
        self.start_file("install/initrd.gz", files)
        self.assertIn("the installer (install/initrd.gz) lacks the check", "\n".join(self.check(self.tree)))
        self.debrand()
        self.assertIn("install/initrd.gz", (self.out / ".changed").read_text().split())
        self.assertEqual(initrd_member(self.out / "install/initrd.gz", "usr/lib/finish-install.d/05spectranox-free-user-name")[1], 0o755)
        apply_out(self.tree, self.out)
        self.assertNotIn("lacks the check", "\n".join(self.check(self.tree)))

    def test_the_new_tree_passes_the_check_once_the_lists_are_made_true(self):
        self.debrand()
        apply_out(self.tree, self.out)
        left = "\n".join(self.check(self.tree))
        self.assertIn("sha256sum.txt names ./live/vmlinuz-7.2.15+kali-amd64, which is not on the ISO", left)
        self.assertIn("sha256sum.txt: the line for ./boot/grub/grub.cfg does not match the file", left)
        self.assertIn("md5sum.txt: the line for ./EFI/boot/grubx64.efi does not match the file", left)
        res = self.run_py("--fix-lists", self.out, self.tree / "sha256sum.txt", self.tree / "md5sum.txt")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(self.check(self.tree), [])
        self.assertNotIn("kali", (self.tree / "sha256sum.txt").read_text())

    def test_only_the_version_text_grub_prints_is_changed(self):
        sbat = b"grub.kali,1,Kali Linux,grub2,2.14-5+kali1,https://pkg.kali.org/pkg/grub2\n"
        agent = b"\r\nUser-Agent: GRUB 2.14-5+kali1\r\n"
        write(self.tree / "EFI/boot/grubx64.efi", grub_binary() + sbat + agent)
        tree_lists(self.tree)
        self.debrand()
        data = (self.out / "EFI/boot/grubx64.efi").read_bytes()
        self.assertIn(GRUB_TEXT + b"2.14-5" + b"\x00" * 7 + b"tail", data)
        self.assertIn(sbat, data, "the SBAT rows are not shown and stay as they are")
        self.assertIn(agent, data, "http.mod sends this text with a fixed length")

    def test_the_installer_keeps_its_root_record(self):
        self.debrand()
        with gzip.open(self.out / "install/gtk/initrd.gz", "rb") as fh:
            names = subprocess.run(["cpio", "-it", "--quiet"], input=fh.read(), capture_output=True, check=True).stdout.decode().split()
        self.assertEqual(names[0], ".", "the root record gives the installer's / its mode")

    def test_a_tree_that_names_no_other_system_is_left_alone(self):
        for rel in ("live/vmlinuz-7.2.15+kali-amd64", "live/initrd.img-7.2.15+kali-amd64"):
            (self.tree / rel).unlink()
        write(self.tree / "live/vmlinuz-7.2.15-amd64", b"kernel")
        write(self.tree / "boot/grub/grub.cfg", "menuentry \"Live\" {\n\tlinux\t/live/vmlinuz-7.2.15-amd64 boot=live\n}\n")
        write(self.tree / "isolinux/live.cfg", "label live\n\tlinux /live/vmlinuz-7.2.15-amd64\n")
        for rel in ("EFI/boot/grubx64.efi", "boot/grub/x86_64-efi/normal.mod"):
            write(self.tree / rel, grub_binary(b"2.14-5"))
        (self.tree / "boot/grub/efi.img").unlink()
        (self.tree / "install/gtk/initrd.gz").unlink()
        (self.tree / "install/initrd.gz").unlink()
        write(self.tree / ".disk/info", "Spectranox Security OS 1.0 - Live/Install amd64 20261223-04:00")
        tree_lists(self.tree)
        self.debrand()
        self.assertEqual((self.out / ".changed").read_text(), "")
        self.assertEqual((self.out / ".remove").read_text(), "")
        self.assertEqual(self.check(self.tree), [])


# Stand-ins for what the user-name check talks to in the installer. They behave as the run 15
# installer's own programs were seen to (its cdebconf with the text frontend, and the account
# step of user-setup-udeb 1.109, run in a scratch root of the start file), in what the check
# depends on:
#   - no question is marked as seen for having been answered (only an answer file does that), so
#     the account step asks again for everything that is not marked;
#   - a question that cannot be shown (a frontend that shows nothing, a seen question, a lower
#     priority than the installation asks at) is skipped with status 30, and RET then holds
#     that status line, not what was read before;
#   - a note is shown and the user goes on; a question waits until the user answers.
STAND_IN_CONFMODULE = r"""# debconf (cdebconf), as a shell library: each question's value and flags are files under $DB.
# db_go "shows" the waiting questions (a line each in $SHOWN); the user's answers to the user
# name come from $ANSWERS, one a line, in turn; with none there it waits, as the installer would.
db_capb () { return 0; }
db_get () {
	if [ -f "$DB/$1/value" ]; then RET=$(cat "$DB/$1/value"); return 0; fi
	RET="10 $1 doesn't exist"; return 10
}
db_set () { mkdir -p "$DB/$1"; printf '%s' "$2" > "$DB/$1/value"; RET=; return 0; }
db_fset () { mkdir -p "$DB/$1"; printf '%s' "$3" > "$DB/$1/$2"; RET=; return 0; }
db_fget () { RET=$(cat "$DB/$1/$2" 2>/dev/null || echo false); return 0; }
db_subst () { mkdir -p "$DB/$1"; printf '%s' "$3" > "$DB/$1/subst-$2"; RET=; return 0; }
_rank () { case "$1" in low) echo 0 ;; medium) echo 1 ;; high) echo 2 ;; *) echo 3 ;; esac; }
db_input () {
	if [ "$(cat "$DB/frontend" 2>/dev/null)" = none ] || [ "$(cat "$DB/$2/seen" 2>/dev/null)" = true ] ||
	   [ "$(_rank "$1")" -lt "$(_rank "$(cat "$DB/priority" 2>/dev/null || echo high)")" ]; then
		RET="30 question skipped"; return 30
	fi
	echo "$2" >> "$DB/queue"; RET="question will be asked"; return 0
}
db_go () {
	[ -f "$DB/queue" ] || return 0
	while read -r q; do
		if [ -f "$DB/$q/subst-USERNAME" ]; then echo "$q $(cat "$DB/$q/subst-USERNAME")" >> "$SHOWN"; else echo "$q" >> "$SHOWN"; fi
		if [ "$q" = passwd/username ]; then
			while [ ! -s "$ANSWERS" ]; do sleep 1; done
			head -n 1 "$ANSWERS" | tr -d '\n' > "$DB/$q/value"
			sed -i 1d "$ANSWERS"
		fi
	done < "$DB/queue"
	rm -f "$DB/queue"
	return 0
}
"""
STAND_IN_USER_SETUP_ASK = r"""#!/bin/sh
# user-setup-ask, as far as the account goes: with root locked an account is always made;
# unless the copied system has an ordinary account, the full name, the user name and the
# password (twice, unless it was given encrypted) are asked at critical priority, each one
# that is not marked seen.
. "$CONFMODULE"
ROOT="$1"
. "$FUNCTIONS"
db_get passwd/root-login
[ "$RET" = false ] && db_set passwd/make-user true
db_get passwd/make-user
if [ "$RET" = true ] && ! is_system_user; then
	db_input critical passwd/user-fullname || true
	db_go || exit 10
	db_input critical passwd/username || true
	db_go || exit 10
	db_get passwd/user-password-crypted || true
	if ! test "$RET"; then
		db_input critical passwd/user-password || true
		db_input critical passwd/user-password-again || true
	fi
	db_go || exit 10
fi
exit 0
"""
STAND_IN_USER_SETUP_FUNCTIONS = r"""# user-setup's functions: an ordinary account is one with an id from 1000 to 59999.
is_system_user () {
	[ -e "$ROOT/etc/passwd" ] && awk -F: '$3 >= 1000 && $3 <= 59999 { found = 1 } END { exit !found }' "$ROOT/etc/passwd"
}
"""
COPIED_PASSWD = ("root:x:0:0:root:/root:/usr/bin/zsh\npostgres:x:120:126:PostgreSQL administrator,,,:/var/lib/postgresql:/bin/bash\n"
                 "ollama:x:995:991::/usr/share/ollama:/bin/false\nlightdm:x:117:122:Light Display Manager:/var/lib/lightdm:/bin/false\n")
COPIED_GROUP = "root:x:0:\npostgres:x:126:\nwireshark:x:131:\nlightdm:x:122:\n"
KEPT = ("passwd/user-fullname", "passwd/user-password", "passwd/user-password-again")
NOT_ASKED = "spectranox: the user name postgres is taken and could not be asked again: no account is made\n"


@unittest.skipUnless(ON_LINUX and have("sh") and have("awk"), "needs a POSIX shell")
class UserNameCheckRunTests(unittest.TestCase):
    """The installer's user-name check (finish-install.d/05spectranox-free-user-name), run: a
    name the copied system uses for an account or a group is refused and asked again until it
    is free, only the name is asked, and nothing repeats without the user. Each run has a time
    limit, and what it started is stopped with it."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="name-check-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.db = self.tmp / "db"
        self.answers = write(self.tmp / "answers", "")
        self.shown = self.tmp / "shown"
        confmodule = write(self.tmp / "confmodule", STAND_IN_CONFMODULE)
        functions = write(self.tmp / "functions.sh", STAND_IN_USER_SETUP_FUNCTIONS)
        self.bin = self.tmp / "bin"
        write(self.bin / "user-setup-ask", STAND_IN_USER_SETUP_ASK, 0o755)
        self.target = self.tmp / "target"
        write(self.target / "etc/passwd", COPIED_PASSWD)
        write(self.target / "etc/group", COPIED_GROUP)
        text = (HOME_UI / "installer/finish-install-free-user-name.sh").read_text()
        for real, count in (("/usr/share/debconf/confmodule", 1), ("/usr/lib/user-setup/functions.sh", 2)):
            self.assertEqual(text.count(real), count, real)
        self.assertGreaterEqual(text.count("/target"), 3)
        text = (text.replace("/usr/share/debconf/confmodule", str(confmodule))
                    .replace("/usr/lib/user-setup/functions.sh", str(functions)).replace("/target", str(self.target)))
        self.script = write(self.tmp / "05spectranox-free-user-name", text, 0o755)
        self.env = dict(ENV, DB=str(self.db), ANSWERS=str(self.answers), SHOWN=str(self.shown), CONFMODULE=str(confmodule),
                        FUNCTIONS=str(functions), PATH=f"{self.bin}{os.pathsep}{os.environ.get('PATH', '/usr/bin:/bin')}")

    def question(self, name, value, seen=False):
        write(self.db / name / "value", value)
        write(self.db / name / "seen", "true" if seen else "false")

    def value(self, name):
        return (self.db / name / "value").read_text()

    def seen(self, names=KEPT):
        return [(self.db / name / "seen").read_text() for name in names]

    def after_the_account_step(self, username, preseeded=False):
        """The installer's answers when finish-install starts. Root is locked by the image's
        answer file. The account is as the user typed it at the account step (no question is
        marked seen for that), or PRESEEDED: as the answer file of an automated install gave
        it (every answer marked seen, and only critical questions asked)."""
        self.question("passwd/root-login", "false", seen=True)
        self.question("passwd/make-user", "true")
        for name, value in (("passwd/user-fullname", "Alice Example"), ("passwd/username", username),
                            ("passwd/user-password", "pw"), ("passwd/user-password-again", "pw")):
            self.question(name, value, seen=preseeded)
        self.question("passwd/user-password-crypted", "")
        write(self.db / "priority", "critical" if preseeded else "high")

    def start(self, typed=(), env=None):
        self.answers.write_text("".join(t + "\n" for t in typed))
        return subprocess.Popen(["sh", str(self.script)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                                env=env or self.env, start_new_session=True)

    def stop(self, proc):
        """Stops the check and everything it started (its account step may be waiting)."""
        try:
            os.killpg(proc.pid, 9)
        except OSError:
            pass
        proc.communicate()

    def what_was_shown(self):
        return self.shown.read_text().splitlines() if self.shown.exists() else []

    def run_check(self, typed=(), env=None):
        proc = self.start(typed, env)
        try:
            _out, err = proc.communicate(timeout=30)
        except subprocess.TimeoutExpired:
            self.stop(proc)
            self.fail("the check went on without end; the last things shown: " + ", ".join(self.what_was_shown()[-6:]))
        self.assertEqual(proc.returncode, 0, err)
        return self.what_was_shown(), self.value("passwd/username"), err

    def test_a_free_name_asks_nothing(self):
        # Also a name that has a taken name in it (lightdm), or is a part of one (postgres).
        for name in ("alice", "lightdmx", "post", "ost"):
            with self.subTest(name=name):
                self.after_the_account_step(name)
                self.assertEqual(self.run_check(), ([], name, ""))

    def test_a_taken_name_is_refused_and_only_the_name_is_asked_again_until_it_is_free(self):
        # An account (postgres, ollama) or a group only (wireshark: adduser would fail on it);
        # the match is on the whole name (light is free though lightdm is taken). The full
        # name and the password the user typed before are not asked again, and stay.
        self.after_the_account_step("postgres")
        shown, name, _err = self.run_check(typed=("ollama", "wireshark", "light"))
        self.assertEqual(shown, ["passwd/username-reserved postgres", "passwd/username",
                                 "passwd/username-reserved ollama", "passwd/username",
                                 "passwd/username-reserved wireshark", "passwd/username"])
        self.assertEqual(name, "light")
        self.assertEqual([self.value(q) for q in KEPT], ["Alice Example", "pw", "pw"])
        self.assertEqual(self.seen(), ["false", "false", "false"], "the installer's marks are put back as they were")
        self.assertEqual(self.value("passwd/make-user"), "true")

    def test_nothing_repeats_while_the_user_is_away(self):
        # A taken name and nobody at the keyboard: one note, one question for the name, and the
        # check waits there (stopped here after a while); when a name comes, it goes on.
        self.after_the_account_step("postgres")
        proc = self.start()
        try:
            with self.assertRaises(subprocess.TimeoutExpired):
                proc.communicate(timeout=4)
            self.assertEqual(self.what_was_shown(), ["passwd/username-reserved postgres", "passwd/username"])
            self.answers.write_text("alice\n")
            proc.communicate(timeout=30)
        finally:
            self.stop(proc)
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(self.what_was_shown(), ["passwd/username-reserved postgres", "passwd/username"])
        self.assertEqual(self.value("passwd/username"), "alice")

    def test_a_system_with_an_ordinary_account_is_left_to_the_installer(self):
        # The installer then asks for no name and makes no account: nothing to refuse, and the
        # note must not come back for ever.
        write(self.target / "etc/passwd", COPIED_PASSWD + "builder:x:1000:1000::/home/builder:/bin/bash\n")
        for preseeded in (False, True):
            with self.subTest(preseeded=preseeded):
                self.after_the_account_step("postgres", preseeded)
                self.assertEqual(self.run_check(), ([], "postgres", ""))

    def test_an_automated_install_with_a_taken_name_asks_for_the_name_once_and_ends(self):
        # Automated install: only critical questions are asked, and its own answer file's
        # answers are marked seen. The note and the name question are critical and the name is
        # marked unseen again, so the user sees both once and types another name; nothing else
        # is asked, and what the answer file gave stays marked.
        self.after_the_account_step("postgres", preseeded=True)
        shown, name, _err = self.run_check(typed=("alice",))
        self.assertEqual((shown, name), (["passwd/username-reserved postgres", "passwd/username"], "alice"))
        self.assertEqual([self.value(q) for q in KEPT], ["Alice Example", "pw", "pw"])
        self.assertEqual(self.seen(), ["true", "true", "true"])

    def test_when_nothing_can_be_shown_no_account_gets_the_taken_name(self):
        # An installation that shows nothing (an unattended one): it ends at once, and the
        # service account does not get the password.
        for preseeded in (False, True):
            with self.subTest(preseeded=preseeded):
                self.after_the_account_step("postgres", preseeded)
                write(self.db / "frontend", "none")
                shown, name, err = self.run_check()
                self.assertEqual((shown, name), ([], "postgres"))
                self.assertEqual(self.value("passwd/make-user"), "false", "06user-setup then makes no account")
                self.assertEqual(err, NOT_ASKED, "the installer's log names the user name")

    def test_no_account_to_make_or_no_account_step_asks_nothing(self):
        self.after_the_account_step("postgres")
        self.question("passwd/make-user", "false")
        self.assertEqual(self.run_check()[:2], ([], "postgres"))
        self.question("passwd/make-user", "true")
        env = dict(self.env, PATH=os.environ.get("PATH", "/usr/bin:/bin"))       # no user-setup-ask
        self.assertEqual(self.run_check(env=env)[:2], ([], "postgres"))


ISO_STUB = r'''import os, sys
src, out = sys.argv[1], sys.argv[2]
if os.environ.get("STUB_FAILS"):
    sys.exit(3)
os.makedirs(out, exist_ok=True)
open(os.path.join(out, ".changed"), "w").write(os.environ.get("STUB_CHANGED", "").replace(",", "\n"))
open(os.path.join(out, ".remove"), "w").write(os.environ.get("STUB_REMOVED", "").replace(",", "\n"))
print("  [debrand] stand-in")
'''


@unittest.skipUnless(ON_LINUX and have("bash"), "needs bash on Linux")
class IsoMapsTests(unittest.TestCase):
    """iso_maps puts the ISO's changed files in, leaves the versioned kernel files out, and
    holds the new initramfs under the names the new ISO still has."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="iso-maps-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.script = write(self.tmp / "patch-iso-packages.sh", PATCH.read_text(encoding="utf-8").replace("\r\n", "\n"))
        self.stubs = self.tmp / "scripts"
        write(self.stubs / "debrand_iso.py", ISO_STUB)
        (self.tmp / "work").mkdir()

    def maps(self, changed="", removed="", fails=False, initrd_name="initrd.img-7.2.15+kali-amd64", base_has=()):
        mnt = self.tmp / "mnt"
        for name in base_has:
            write(mnt / "live" / name, b"initramfs")
        body = (f'source "{self.script}"\nset_work "{self.tmp / "work"}"\n'
                f'SCRIPTS="{self.stubs}"; MNT="{mnt}"; HOME_UI=/assets; OS_VERSION_ID=1.0; BASE_ISO=/nonexistent.iso\n'
                f'NEW_SQ=/w/new.squashfs; NEW_INITRD=/w/new-initrd.img; INITRD_NAME="{initrd_name}"\n'
                'iso_maps > /dev/null\n'
                'printf "MAP %s\\n" "${MAPS[@]}"; printf "OVR %s\\n" "${OVERRIDES[@]}"; printf "XRM %s\\n" "${XRM[@]}"\n'
                'echo "KEPT ${INITRD_KEPT}"\n')
        env = dict(ENV, STUB_CHANGED=changed, STUB_REMOVED=removed)
        if fails:
            env["STUB_FAILS"] = "1"
        return subprocess.run(["bash", "-c", body], capture_output=True, text=True, timeout=60, env=env)

    def lines(self, res, kind):
        return [l[len(kind) + 1:] for l in res.stdout.splitlines() if l.startswith(kind + " ")]

    def test_the_versioned_files_are_left_out_and_the_changed_ones_mapped(self):
        res = self.maps(changed="boot/grub/grub.cfg,.disk/info",
                        removed="live/initrd.img-7.2.15+kali-amd64,live/vmlinuz-7.2.15+kali-amd64",
                        base_has=("initrd.img", "initrd.img-7.2.15+kali-amd64"))
        self.assertEqual(res.returncode, 0, res.stderr)
        work = self.tmp / "work"
        self.assertEqual(self.lines(res, "MAP"), [
            "-map", "/w/new.squashfs", "/live/filesystem.squashfs", "-map", "/w/new-initrd.img", "/live/initrd.img",
            "-map", f"{work}/iso-files/boot/grub/grub.cfg", "/boot/grub/grub.cfg",
            "-map", f"{work}/iso-files/.disk/info", "/.disk/info"])
        self.assertEqual(self.lines(res, "OVR"), ["--override", "./live/filesystem.squashfs=/w/new.squashfs",
                                                  "--override", "./live/initrd.img=/w/new-initrd.img"])
        self.assertEqual(self.lines(res, "XRM"), ["-rm", "/live/initrd.img-7.2.15+kali-amd64", "/live/vmlinuz-7.2.15+kali-amd64", "--"])
        self.assertIn("KEPT 0", res.stdout)

    def test_a_versioned_initramfs_that_stays_is_held_under_both_names(self):
        # A base whose versioned initramfs names no other system keeps it.
        res = self.maps(initrd_name="initrd.img-7.2.15-amd64", base_has=("initrd.img", "initrd.img-7.2.15-amd64"))
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("/live/initrd.img-7.2.15-amd64", self.lines(res, "MAP"))
        self.assertIn("./live/initrd.img-7.2.15-amd64=/w/new-initrd.img", self.lines(res, "OVR"))
        self.assertIn("KEPT 1", res.stdout)

    def test_a_base_without_the_versioned_files_gets_none_back(self):
        # An ISO this patch or a build has already written: /live/vmlinuz and /live/initrd.img only.
        res = self.maps(base_has=("initrd.img",))
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertFalse([m for m in self.lines(res, "MAP") if m.startswith("/live/initrd.img-")], res.stdout)
        self.assertFalse([o for o in self.lines(res, "OVR") if "initrd.img-" in o])
        self.assertIn("KEPT 0", res.stdout)

    def test_a_failed_preparation_stops_the_patch(self):
        res = self.maps(fails=True)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("ERROR: the ISO's own files could not be prepared", res.stderr)
        self.assertNotIn("KEPT", res.stdout)


HOOKS = HERE.parent / "live-build" / "overlay" / "hooks" / "live"
ISO_HOOK = HOOKS / "0410-iso-files-name-no-other-system.hook.binary"
IMAGE_HOOK = HOOKS / "0610-nothing-a-user-sees-names-the-base.hook.chroot"
BUILD_ISO = SCRIPTS / "build-iso.sh"


@unittest.skipUnless(ON_LINUX and have("cpio") and have("mdir"), "needs Linux, cpio and mtools (the builder)")
class BuildHookTests(unittest.TestCase):
    """Hook 0410 runs in the ISO's tree of a build (live-build's binary stage, before the
    checksum lists are made); hook 0610 runs in the chroot after hook 0600."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="debrand-hooks-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.tree = self.tmp / "binary"
        make_iso(self.tree, self.tmp)
        for name in ("sha256sum.txt", "md5sum.txt"):       # live-build makes them after the hooks
            (self.tree / name).unlink()
        write(self.tmp / "chroot/etc/os-release", 'NAME="Spectranox Security OS"\nVERSION_ID="1.0"\n')
        self.hook = write(self.tmp / "hook", ISO_HOOK.read_text(encoding="utf-8").replace("\r\n", "\n"), 0o755)
        self.env = dict(ENV, SPECTRANOX_SCRIPTS=str(SCRIPTS), SPECTRANOX_HOME_UI=str(HOME_UI))

    def run_hook(self):
        return subprocess.run(["sh", str(self.hook)], cwd=self.tree, capture_output=True, text=True, timeout=300, env=self.env)

    def test_the_iso_hook_leaves_nothing_a_user_sees(self):
        res = self.run_hook()
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertIn("The ISO's own files name no other system", res.stdout)
        check = subprocess.run([sys.executable, str(ISO), "--check", str(self.tree)], capture_output=True, text=True, env=ENV)
        self.assertEqual(check.stdout, "")
        self.assertFalse((self.tree / "live/vmlinuz-7.2.15+kali-amd64").exists())
        self.assertTrue((self.tree / "live/vmlinuz").exists())
        self.assertIn("/live/vmlinuz boot=live", (self.tree / "boot/grub/grub.cfg").read_text())
        self.assertTrue((self.tree / ".disk/info").read_text().startswith("Spectranox Security OS 1.0 "))

    def test_the_iso_hook_stops_the_build_when_a_name_is_left(self):
        (self.tree / "live/vmlinuz").unlink()      # no plain kernel to point the menus at
        res = self.run_hook()
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("ERROR: the ISO's own files are not as they must be", res.stderr)
        self.assertIn("boot menu boot/grub/grub.cfg names /live/vmlinuz-7.2.15+kali-amd64", res.stderr)

    def test_the_image_hook_stops_when_its_files_were_not_staged(self):
        text = IMAGE_HOOK.read_text(encoding="utf-8").replace("\r\n", "\n").replace("D=/opt/spectranox-names", f"D={self.tmp}/empty")
        hook = write(self.tmp / "image-hook", text, 0o755)
        res = subprocess.run(["sh", str(hook)], capture_output=True, text=True, timeout=60)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("build-iso.sh did not stage them", res.stderr)

    def test_the_settings_hook_runs_last_checks_and_cleans_up(self):
        hook_path = IMAGE_HOOK.parent / "spectranox-package-settings.hook.chroot"
        build = BUILD_ISO.read_text(encoding="utf-8")
        self.assertIn('/opt/spectranox-package-settings"\nfor f in package_settings.py debrand_image.py; do', build)
        self.assertLess("kali-hacks.chroot", hook_path.name, "after Kali's own hook, which changes a settings file too")
        self.assertLess(IMAGE_HOOK.name, hook_path.name)
        staged = self.tmp / "settings"
        text = hook_path.read_text(encoding="utf-8").replace("\r\n", "\n").replace("D=/opt/spectranox-package-settings", f"D={staged}")
        hook = write(self.tmp / "settings-hook", text, 0o755)
        res = subprocess.run(["sh", str(hook)], capture_output=True, text=True, timeout=60)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("build-iso.sh did not stage them", res.stderr)
        # A stand-in tool: settles in build mode, then reports what is left in --check mode.
        for left in ("", "/etc/tor/torrc"):
            with self.subTest(left=left):
                staged.mkdir(exist_ok=True)
                write(staged / "debrand_image.py", "")
                write(staged / "package_settings.py", "import sys\n"
                      f"print({left!r}) if sys.argv[1] == '--check' and {left!r} else None\n")
                res = subprocess.run(["sh", str(hook)], capture_output=True, text=True, timeout=60)
                if left:
                    self.assertNotEqual(res.returncode, 0)
                    self.assertIn("an update would still stop or fail on these", res.stderr)
                    self.assertIn(left, res.stderr)
                else:
                    self.assertEqual(res.returncode, 0, res.stderr)
                    self.assertFalse(staged.exists(), "the staged files do not stay in the image")

    def test_the_build_stages_what_the_image_hook_runs(self):
        build = BUILD_ISO.read_text(encoding="utf-8")
        hook = IMAGE_HOOK.read_text(encoding="utf-8")
        self.assertIn("/workspace/live-build/scripts/debrand_image.py > \"$VARIANT_DIR/includes.chroot/opt/spectranox-names/debrand_image.py\"", build)
        self.assertIn("/workspace/live-build/home-ui/web /workspace/live-build/home-ui/activation", build)
        self.assertIn('"$VARIANT_DIR/includes.chroot/opt/spectranox-names/grub-theme/"', build)
        self.assertIn("D=/opt/spectranox-names\n", hook, "not /opt/spectranox-desktop: hook 0600 takes that away first")
        self.assertIn('rm -rf "$D"', hook, "the staged files do not stay in the image")
        self.assertIn('python3 "$D/debrand_image.py" / "$D/debrand-assets" $THEME', hook)
        self.assertLess("0600-spectranox-optimize.hook.chroot", IMAGE_HOOK.name, "after the hook that writes the themes")
        self.assertLess("0400-boot-branding.hook.binary", ISO_HOOK.name, "after the hook that writes the menus")
        for asset in ("web/homepage.html", "activation/shield.png", "activation/wordmark.png"):
            self.assertTrue((HOME_UI / asset).is_file(), asset)


@unittest.skipUnless(ON_LINUX and have("xorriso") and have("mformat") and have("bash"), "needs xorriso and mtools (the builder)")
class BootPartitionTests(unittest.TestCase):
    """A USB stick boots from the partition appended to the ISO (MBR partition 2), which
    "-boot_image any replay" copies from the base ISO: a changed efi.img must go there too."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="boot-partition-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        tree = self.tmp / "tree"
        write(tree / "live/initrd.img", b"initramfs")
        self.old_efi = self.fat(self.tmp / "old-efi.img", grub_binary())
        (tree / "boot/grub").mkdir(parents=True)
        shutil.copyfile(self.old_efi, tree / "boot/grub/efi.img")
        self.base = self.tmp / "base.iso"
        subprocess.run(["xorriso", "-outdev", str(self.base), "-map", str(tree), "/",
                        "-boot_image", "any", "efi_path=/boot/grub/efi.img", "-boot_image", "any", "platform_id=0xef",
                        "-append_partition", "2", "0x01", str(self.old_efi)], check=True, capture_output=True)
        self.new_efi = self.fat(self.tmp / "new-efi.img", grub_binary(b"2.14-5\0\0\0\0\0\0"))
        self.script = write(self.tmp / "patch-iso-packages.sh", PATCH.read_text(encoding="utf-8").replace("\r\n", "\n"))
        self.stubs = self.tmp / "scripts"
        write(self.stubs / "debrand_iso.py", ISO_STUB.replace('open(os.path.join(out, ".changed")',
              'os.makedirs(os.path.join(out, "boot/grub"), exist_ok=True); '
              f'__import__("shutil").copyfile("{self.new_efi}", os.path.join(out, "boot/grub/efi.img")); '
              'open(os.path.join(out, ".changed")'))
        (self.tmp / "work").mkdir()
        write(self.tmp / "new.squashfs", b"squashfs")
        write(self.tmp / "new-initrd.img", b"initramfs")

    def fat(self, path, grub):
        subprocess.run(["mformat", "-C", "-f", "1440", "-i", str(path), "::"], check=True, capture_output=True)
        subprocess.run(["mmd", "-i", str(path), "::/EFI", "::/EFI/boot"], check=True, capture_output=True)
        write(self.tmp / "grubx64.efi", grub)
        subprocess.run(["mcopy", "-o", "-i", str(path), str(self.tmp / "grubx64.efi"), "::/EFI/boot/grubx64.efi"],
                       check=True, capture_output=True)
        return path

    def patch(self, with_append=True):
        new = self.tmp / "new.iso"
        body = (f'source "{self.script}"\nset_work "{self.tmp / "work"}"\n'
                f'SCRIPTS="{self.stubs}"; MNT="{self.tmp / "tree"}"; HOME_UI=/assets; OS_VERSION_ID=1.0; BASE_ISO="{self.base}"\n'
                f'NEW_SQ="{self.tmp / "new.squashfs"}"; NEW_INITRD="{self.tmp / "new-initrd.img"}"; INITRD_NAME=initrd.img-7.2.15-amd64\n'
                'iso_maps > /dev/null\n'
                + ('' if with_append else 'APPEND=()\n') +
                f'xorriso -indev "$BASE_ISO" -outdev "{new}" -boot_image any replay -overwrite on "${{MAPS[@]}}" "${{XRM[@]}}" "${{APPEND[@]}}"\n')
        res = subprocess.run(["bash", "-c", body], capture_output=True, text=True, timeout=120,
                             env=dict(ENV, STUB_CHANGED="boot/grub/efi.img"))
        self.assertEqual(res.returncode, 0, res.stderr[-2000:])
        tree = self.tmp / "new-tree"
        shutil.rmtree(tree, True)
        subprocess.run(["xorriso", "-osirrox", "on", "-indev", str(new), "-extract", "/", str(tree)], check=True, capture_output=True)
        check = subprocess.run([sys.executable, str(ISO), "--check", str(tree), str(new)], capture_output=True, text=True, env=ENV)
        self.assertEqual(check.returncode, 0, check.stderr)
        return check.stdout

    def test_the_changed_efi_image_reaches_the_usb_boot_partition(self):
        self.assertEqual(self.patch(), "")

    def test_without_it_the_check_sees_the_old_partition(self):
        self.assertIn("the partition a USB stick boots from (MBR partition 2) is not the ISO's /boot/grub/efi.img",
                      self.patch(with_append=False))


class OtherPatchesTests(unittest.TestCase):
    """The older patch commands (manage.ps1 patch-iso, bake-os, patch-home-ui and the rest)
    copy files into the image too: each holds the image to the same rule before the guard
    signs it, and none puts the versioned initramfs back into an ISO that has none."""

    SCRIPTS_RUNNING_IT = ("patch-iso-terminal-ai.sh", "patch-iso-home-ui.sh", "patch-iso-desktop.sh",
                          "patch-iso-optimize.sh", "patch-iso-boot-sequence.sh")

    def test_each_runs_the_rule_before_the_guard_signs(self):
        for name in self.SCRIPTS_RUNNING_IT:
            with self.subTest(script=name):
                text = (SCRIPTS / name).read_text(encoding="utf-8")
                rule = text.index('python3 /workspace/live-build/scripts/debrand_image.py "$SQ" /workspace/live-build/home-ui')
                signed = text.index('bash /workspace/live-build/security/guard-root.sh "$SQ"')
                self.assertLess(rule, signed)
                self.assertEqual(text.count("python3 /workspace/live-build/scripts/debrand_image.py"), 1)

    def test_the_boot_sequence_patch_maps_the_versioned_initramfs_only_where_the_iso_has_it(self):
        text = (SCRIPTS / "patch-iso-boot-sequence.sh").read_text(encoding="utf-8")
        self.assertNotIn('-map "${WORK}/new-initrd.img" "/live/${NEW_INITRD_BASE}" \\\n', text)
        self.assertIn('"${VER_INITRD_ARGS[@]}"', text)
        self.assertIn('grep -q -x -F "${NEW_INITRD_BASE}"', text)

    def test_the_login_screen_gets_the_theme_under_the_name_the_image_has(self):
        text = (SCRIPTS / "apply-desktop-branding.sh").read_text(encoding="utf-8")
        self.assertIn('[[ -d "${ROOT}/usr/share/themes/Spectranox-Dark" ]] && GREETER_THEME="Spectranox-Dark"', text)
        self.assertIn("theme-name=${GREETER_THEME}", text)
        self.assertNotIn("theme-name=Kali-Dark", text)


# ---------------------------------------------------------------------------------------------
# The installer's texts name Spectranox, not the system the base is built from (the owner,
# 2026-12-24). Stand-ins cut from the run 19 medium: the start files' own texts, and two
# packages the installer loads from the medium, with the package index that holds them.
HINDI = "\u0921\u0947\u092c\u093f\u092f\u0928"                              # the name in Devanagari
BENGALI = "\u09a1\u09c7\u09ac\u09bf\u09df\u09be\u09a8"                      # the name in Bengali
KOREAN = "\ub370\ube44\uc548"                                              # the name in Korean
START_TEXTS = (
    "Template: debian-installer/main-menu-title\nType: text\nDescription: Debian installer main menu\n"
    "Description-de.UTF-8: Debian-Installer --- Hauptmen\u00fc\n"
    f"Description-hi.UTF-8: {HINDI} \u0938\u0902\u0938\u094d\u0925\u093e\u092a\u0915 \u092e\u0947\u0928\u0942\n"
    f"Description-bn.UTF-8: {BENGALI}\u09c7\u09b0 \u09aa\u09cd\u09b0\u09a7\u09be\u09a8 \u09ae\u09c7\u09a8\u09c1\n\n"
    "Template: cdrom-checker/askmount\nType: note\nDescription: Insert Debian installation media\n"
    " Please insert one of the official Debian installation media before\n continuing.\n"
    "Description-fi.UTF-8: Aseta Debianin asennusmedia\n Aseta jokin virallisista Debian-asennusmedioista.\n\n"
    "Template: debian-installer/terminal-plugin-unavailable\nType: error\nDescription: Terminal plugin not available\n"
    " This build of the debian-installer requires the terminal plugin in\n order to display a shell.\n"
    "Description-cy.UTF-8: Dim ategyn\n Mae'r fersiwn hwn o'r sefydlydd-debian angen yr ategyn.\n\n"
    "Template: anna/no_kernel_modules\nType: boolean\nDefault: false\n"
    "Description: Continue the install without loading kernel modules?\n No kernel modules were found.\n .\n"
    " You should make sure that your installation image is up-to-date, or - if\n"
    " that's the case - try a different mirror, preferably deb.debian.org.\n .\n The installation will probably fail.\n"
    "Description-de.UTF-8: Installation ohne Kernel-Module fortsetzen?\n Es wurden keine Kernel-Module gefunden.\n .\n"
    " Sie sollten einen anderen Spiegel-Server ausprobieren, vorzugsweise\n deb.debian.org.\n .\n"
    " Die Installation wird wahrscheinlich fehlschlagen.\n"
    "Description-ko.UTF-8: \uacc4\uc18d?\n \ubaa8\ub4c8 \uc5c6\uc74c.\n .\n"
    " \ub2e4\ub978 \ubbf8\ub7ec \uc0ac\uc774\ud2b8\ub97c (deb.debian.org \ucd94\ucc9c) \uc0ac\uc6a9\ud574 \ubcf4\uc2ed\uc2dc\uc624.\n .\n \uc2e4\ud328.\n"
    "Description-hu.UTF-8: Folytatod?\n Nincs modul.\n .\n"
    " Pr\u00f3b\u00e1lj meg egy m\u00e1sik t\u00fck\u00f6rszervert, lehet\u0151leg a deb.debian.org oldalt.\n .\n Hib\u00e1s lesz.\n\n"
    "Template: cdrom/suite\nType: select\nChoices: stable, testing\nDescription: for internal use only\n"
    " Debian version to install\n")
MIRROR_TEXTS = (
    "Template: mirror/http/mirror\nType: select\nChoices: a.example, b.example\nDefault: deb.debian.org\n"
    "Description: Debian archive mirror:\n Please select a Debian archive mirror.\n .\n"
    " Usually, deb.debian.org is a good choice.\n"
    "Description-fr.UTF-8: Miroir de l'archive Debian :\n Veuillez choisir un miroir de l'archive Debian.\n .\n"
    " G\u00e9n\u00e9ralement, deb.debian.org est un choix pertinent.\n\n"
    "Template: mirror/http/directory\nType: string\nDefault: /debian/\nDescription: Debian archive mirror directory:\n"
    " Please enter the directory in which the mirror of the Debian archive is\n located.\n\n"
    "Template: partman-partitioning/unknown_label\nType: boolean\nDefault: true\nDescription: Continue with partitioning?\n"
    " This partitioner doesn't have information about the default type of\n"
    " the partition tables on your architecture.  Please send an e-mail\n"
    " message to debian-boot@lists.debian.org with information.\n .\n Please note the rest.\n"
    "Description-sv.UTF-8: Forts\u00e4tt partitionering?\n Den h\u00e4r partitioneraren har ingen information. Skicka ett\n"
    " e-postmeddelande till debian-boot@lists.debian.org med information.\n .\n Observera resten.\n"
    "Description-lt.UTF-8: Ar t\u0119sti?\n Programa neturi informacijos. Nusi\u0173skite el. lai\u0161k\u0105 adresu\n"
    " debian-boot@lists.debian.org su \u0161ia informacija.\n .\n Pastaba.\n\n"
    "Template: nobootloader/confirmation\nType: note\nDescription: Setting firmware variables\n"
    "  setenv -p boot_debian \"ramdisk ${INITRD}\"\n .\n Just issue the command \"boot_debian\" at the prompt.\n\n"
    "Template: finish-install/reboot_in_progress\nType: note\nDescription: Installation complete\n Time to boot.\n"
    f"Description-ko.UTF-8: \uc124\uce58\ub97c \ub9c8\ucce4\uc2b5\ub2c8\ub2e4\n \uc0c8 {KOREAN} \uc2dc\uc2a4\ud15c\uc73c\ub85c \ubd80\ud305\ud569\ub2c8\ub2e4.\n")
PLAIN_TEXTS = "Template: plain/question\nType: string\nDefault: /debian/\nDescription: Folder:\n Please enter the folder.\n"
INDEX = "dists/kali-rolling/main/debian-installer/binary-amd64"


def package_templates(path):
    """The templates file of a package, as text; None when it has none."""
    import io
    import tarfile
    control = subprocess.run(["dpkg-deb", "--ctrl-tarfile", str(path)], capture_output=True, check=True).stdout
    with tarfile.open(fileobj=io.BytesIO(control)) as tar:
        for member in tar:
            if member.name in ("./templates", "templates"):
                return tar.extractfile(member).read().decode("utf-8")
    return None


def index_of(tree, with_release=True):
    """The package index of the stand-in medium for the packages in its pool-udeb, in both
    forms, and the Release file that holds the index, as the base system's medium has them."""
    stanzas = []
    for path in sorted((tree / "pool-udeb").rglob("*.udeb")):
        data = path.read_bytes()
        fields = subprocess.run(["dpkg-deb", "-f", str(path)], capture_output=True, text=True, check=True).stdout.strip()
        stanzas.append(f"{fields}\nFilename: {path.relative_to(tree).as_posix()}\nSize: {len(data)}\n"
                       f"MD5sum: {hashlib.md5(data).hexdigest()}\nSHA1: {hashlib.sha1(data).hexdigest()}\n"      # noqa: S324
                       f"SHA256: {hashlib.sha256(data).hexdigest()}\nSHA512: {hashlib.sha512(data).hexdigest()}\n")
    text = "\n".join(stanzas).encode()
    write(tree / INDEX / "Packages", text)
    write(tree / INDEX / "Packages.gz", gzip.compress(text))
    other = b"Package: a-system-package\nFilename: pool/main/a/a.deb\nSize: 1\n"
    write(tree / "dists/kali-rolling/main/binary-amd64/Packages", other)
    if with_release:
        lines = ["Origin: Debian", "Label: Debian", "Suite: kali-rolling", "Codename: kali-rolling"]
        for title, new in (("MD5Sum", hashlib.md5), ("SHA1", hashlib.sha1), ("SHA256", hashlib.sha256), ("SHA512", hashlib.sha512)):
            lines.append(title + ":")
            for rel in ("main/binary-amd64/Packages", "main/debian-installer/binary-amd64/Packages",
                        "main/debian-installer/binary-amd64/Packages.gz"):
                data = (tree / "dists/kali-rolling" / rel).read_bytes()
                lines.append(f" {new(data).hexdigest()} {len(data):16d} {rel}")
        write(tree / "dists/kali-rolling/Release", "\n".join(lines) + "\n")
    if not (tree / "dists/stable").exists():
        os.symlink("kali-rolling", tree / "dists/stable")


@unittest.skipUnless(ON_LINUX and have("cpio") and have("mdir") and have("dpkg-deb"), "needs Linux, cpio, mtools and dpkg-deb (the builder)")
class InstallerNamesSpectranoxTests(unittest.TestCase):
    """Every text the installer can show a person names Spectranox: in its start files and in
    the packages it loads from the medium, in English and in every other language."""

    run_py, check, debrand = DebrandIsoTests.run_py, DebrandIsoTests.check, DebrandIsoTests.debrand
    start_file, good_start_file, udeb = DebrandIsoTests.start_file, DebrandIsoTests.good_start_file, DebrandIsoTests.udeb

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="installer-names-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.tree = self.tmp / "iso"
        make_iso(self.tree, self.tmp)
        self.out = self.tmp / "out"
        for rel in ("install/initrd.gz", "install/gtk/initrd.gz"):
            files = self.good_start_file(PRESEED)
            files["var/lib/dpkg/info/main-menu.templates"] = START_TEXTS
            if "gtk" in rel:
                files["usr/share/graphics/logo_installer.png"] = "the base system's banner"
            self.start_file(rel, files)
        self.mirror = self.udeb("mirror-udeb", templates=MIRROR_TEXTS, steps=("usr/lib/mirror/run",))
        self.plain = self.udeb("plain-udeb", templates=PLAIN_TEXTS)
        self.bare = self.udeb("bare-udeb")
        index_of(self.tree)
        tree_lists(self.tree)
        self.iso = load_module(ISO, "debrand_iso_names")

    def texts(self, source):
        """{template: {field: text}} of a start file (its path on the medium) or of a package."""
        if str(source).endswith(".udeb"):
            return self.iso.template_fields(package_templates(source))
        return self.iso.template_fields(initrd_member(self.tree / source, "var/lib/dpkg/info/main-menu.templates")[0].decode("utf-8"))

    def bake(self):
        """A run, its files put in place, the checksum lists made true: what a bake does."""
        res = self.debrand()
        apply_out(self.tree, self.out)
        lists = self.run_py("--fix-lists", self.out, self.tree / "sha256sum.txt", self.tree / "md5sum.txt")
        self.assertEqual(lists.returncode, 0, lists.stderr)
        return res

    def named(self, tree=None):
        return [line for line in self.check(tree or self.tree) if "with the name of the system the base is built from" in line]

    def test_the_check_names_every_text_with_its_template_before(self):
        found = self.named()
        for rel in ("install/initrd.gz", "install/gtk/initrd.gz"):
            start = f"the installer ({rel}) shows "
            end = " with the name of the system the base is built from: "
            for what in ("debian-installer/main-menu-title (Description and 3 more)" + end + "Debian installer main menu",
                         "cdrom-checker/askmount (Description and 1 more)" + end + "Insert Debian installation media",
                         "debian-installer/terminal-plugin-unavailable (Description and 1 more)" + end
                         + "This build of the debian-installer requires the terminal plugin in",
                         "anna/no_kernel_modules (Description)" + end + "that's the case - try a different mirror, preferably deb.debian.org.",
                         "mirror/http/mirror (Description and 1 more) (from mirror-udeb_1_all.udeb)" + end + "Debian archive mirror:",
                         "mirror/http/directory (Description) (from mirror-udeb_1_all.udeb)" + end + "Debian archive mirror directory:",
                         "partman-partitioning/unknown_label (Description) (from mirror-udeb_1_all.udeb)" + end
                         + "message to debian-boot@lists.debian.org with information.",
                         "nobootloader/confirmation (Description) (from mirror-udeb_1_all.udeb)" + end
                         + "setenv -p boot_debian \"ramdisk ${INITRD}\"",
                         # Named by a translation alone: the English text has no name in it.
                         "finish-install/reboot_in_progress (Description-ko.UTF-8) (from mirror-udeb_1_all.udeb)" + end
                         + f"\uc0c8 {KOREAN} \uc2dc\uc2a4\ud15c\uc73c\ub85c \ubd80\ud305\ud569\ub2c8\ub2e4."):
                self.assertIn(start + what, found)
        self.assertEqual(len(found), 2 * 9)
        text = "\n".join(found)
        self.assertNotIn("cdrom/suite", text, "a text for the installer's own use is shown to nobody")
        self.assertNotIn("plain/question", text, "a folder a question fills in is a value, not the name")
        self.assertNotIn("(Default", text)

    def test_what_a_question_fills_in_and_its_choices_are_looked_at_and_never_rewritten(self):
        texts = ("Template: x/system\nType: string\nDefault: Debian\nDescription: System:\n\n"
                 "Template: x/answered\nType: string\nDefault: Debian\nDescription: Answered:\n\n"
                 "Template: x/values\nType: string\nDefault: deb.debian.org /debian/ debian-tor 0.debian.pool.ntp.org\nDescription: Values:\n\n"
                 "Template: x/pick\nType: select\nChoices: plain, Debian mirror\nDescription: Pick one:\n\n"
                 # An address of the base project in a text nobody has looked at and reworded.
                 "Template: x/where\nType: note\nDescription: Help:\nDescription-de.UTF-8: Hilfe:\n Siehe www.debian.org.\n")
        self.mirror.unlink()
        extra = self.udeb("values-udeb", templates=texts)
        files = self.good_start_file(CLEAN_PRESEED + "d-i x/answered string spectranox\n")
        self.start_file("install/initrd.gz", files)
        self.start_file("install/gtk/initrd.gz", dict(files, **{"usr/share/graphics/logo_installer.png": "banner"}))
        index_of(self.tree)
        tree_lists(self.tree)
        expected = [f"the installer ({rel}) shows {what} (from values-udeb_1_all.udeb) with the name of the system the base is "
                    f"built from: {line}" for rel in ("install/gtk/initrd.gz", "install/initrd.gz")
                    for what, line in (("x/pick (Choices)", "plain, Debian mirror"), ("x/system (Default)", "Debian"),
                                       ("x/where (Description-de.UTF-8)", "Siehe www.debian.org."))]
        self.assertEqual(sorted(self.named()), sorted(expected))
        # A run changes none of them (the answer to a choice is the English choice itself, what a
        # question fills in is a value the installer works with, and an address is never made
        # into another): the check goes on naming them, for a person to reword.
        before = extra.read_bytes()
        self.bake()
        self.assertEqual(extra.read_bytes(), before)
        self.assertEqual(sorted(self.named()), sorted(expected))

    def test_a_run_leaves_no_text_a_person_is_shown_with_the_name(self):
        originals = {path: path.read_bytes() for path in (self.mirror, self.plain, self.bare)}
        res = self.bake()
        self.assertEqual(self.check(self.tree), [], "the finished medium passes the check")
        changed = (self.out / ".changed").read_text().split()
        for rel in ("install/initrd.gz", "install/gtk/initrd.gz", "pool-udeb/main/x/mirror-udeb_1_all.udeb",
                    INDEX + "/Packages", INDEX + "/Packages.gz", "dists/kali-rolling/Release"):
            self.assertIn(rel, changed)
        self.assertEqual([rel for rel in changed if rel.startswith(("pool-udeb/", "dists/"))],
                         sorted(["pool-udeb/main/x/mirror-udeb_1_all.udeb", "dists/kali-rolling/Release", INDEX + "/Packages",
                                 INDEX + "/Packages.gz"]),
                         "only the package whose texts change, the index that holds it and that index's Release")
        self.assertIn("installer texts: ", res.stdout)
        # The start files: the product's name where the base system's stood, in every language.
        for rel in ("install/initrd.gz", "install/gtk/initrd.gz"):
            with self.subTest(start_file=rel):
                texts = self.texts(rel)
                menu = texts["debian-installer/main-menu-title"]
                self.assertEqual(menu["Description"], "Spectranox installer main menu")
                self.assertEqual(menu["Description-de.UTF-8"], "Spectranox-Installer --- Hauptmen\u00fc")
                self.assertEqual(menu["Description-hi.UTF-8"], "Spectranox \u0938\u0902\u0938\u094d\u0925\u093e\u092a\u0915 \u092e\u0947\u0928\u0942")
                # An ending that began with a vowel sign keeps its vowel, as a letter of its own.
                self.assertEqual(menu["Description-bn.UTF-8"], "Spectranox-\u098f\u09b0 \u09aa\u09cd\u09b0\u09a7\u09be\u09a8 \u09ae\u09c7\u09a8\u09c1")
                media = texts["cdrom-checker/askmount"]
                self.assertEqual(media["Description"], "Insert Spectranox installation media\nPlease insert one of the official "
                                                       "Spectranox installation media before\ncontinuing.")
                self.assertEqual(media["Description-fi.UTF-8"], "Aseta Spectranoxin asennusmedia\nAseta jokin virallisista "
                                                                "Spectranox-asennusmedioista.")
                plugin = texts["debian-installer/terminal-plugin-unavailable"]
                self.assertEqual(plugin["Description"], "Terminal plugin not available\nThis build of the Spectranox installer "
                                                        "requires the terminal plugin in\norder to display a shell.")
                self.assertEqual(plugin["Description-cy.UTF-8"], "Dim ategyn\nMae'r fersiwn hwn o'r sefydlydd-Spectranox angen yr ategyn.")
                self.assertEqual(texts["cdrom/suite"]["Choices"], "stable, testing")
                # The advice that named a host of the base project: reworded where the sentence
                # allows it, and left as it is where it is built another way.
                advice = texts["anna/no_kernel_modules"]
                self.assertEqual(advice["Description"], "Continue the install without loading kernel modules?\nNo kernel modules were "
                                 "found.\n.\nYou should make sure that your installation image is up-to-date, or - if\nthat's the case "
                                 "- try a different mirror.\n.\nThe installation will probably fail.")
                self.assertEqual(advice["Description-de.UTF-8"].split("\n.\n")[1], "Sie sollten einen anderen Spiegel-Server ausprobieren.")
                self.assertEqual(advice["Description-ko.UTF-8"].split("\n.\n")[1],
                                 "\ub2e4\ub978 \ubbf8\ub7ec \uc0ac\uc774\ud2b8\ub97c \uc0ac\uc6a9\ud574 \ubcf4\uc2ed\uc2dc\uc624.")
                self.assertIn("lehet\u0151leg a deb.debian.org oldalt.", advice["Description-hu.UTF-8"])
                self.assertEqual(advice["Default"], "false")
        self.assertIn("installer texts left as they are, with an address of the base project (2): anna/no_kernel_modules "
                      "(Description-hu.UTF-8); partman-partitioning/unknown_label (Description-lt.UTF-8)", res.stdout)
        # The package the installer loads from the medium.
        texts = self.texts(self.mirror)
        mirror = texts["mirror/http/mirror"]
        self.assertEqual(mirror["Description"], "Spectranox archive mirror:\nPlease select a Spectranox archive mirror.")
        self.assertEqual(mirror["Description-fr.UTF-8"], "Miroir de l'archive Spectranox :\nVeuillez choisir un miroir de l'archive Spectranox.")
        self.assertEqual((mirror["Default"], mirror["Choices"]), ("deb.debian.org", "a.example, b.example"), "values stay")
        self.assertEqual(texts["mirror/http/directory"]["Default"], "/debian/")
        label = texts["partman-partitioning/unknown_label"]
        self.assertEqual(label["Description"], "Continue with partitioning?\nThis partitioner doesn't have information about the "
                         "default type of\nthe partition tables on your architecture.\n.\nPlease note the rest.")
        self.assertEqual(label["Description-sv.UTF-8"], "Forts\u00e4tt partitionering?\nDen h\u00e4r partitioneraren har ingen "
                         "information.\n.\nObservera resten.")
        self.assertIn("adresu\ndebian-boot@lists.debian.org su", label["Description-lt.UTF-8"], "a sentence built another way is left")
        self.assertEqual(texts["nobootloader/confirmation"]["Description"], "Setting firmware variables\nsetenv -p boot_spectranox "
                         "\"ramdisk ${INITRD}\"\n.\nJust issue the command \"boot_spectranox\" at the prompt.")
        self.assertEqual(texts["finish-install/reboot_in_progress"]["Description-ko.UTF-8"].split("\n")[1],
                         "\uc0c8 Spectranox \uc2dc\uc2a4\ud15c\uc73c\ub85c \ubd80\ud305\ud569\ub2c8\ub2e4.")
        self.assertEqual(list(texts), list(self.iso.template_fields(MIRROR_TEXTS)), "no template is added, dropped or renamed")
        # Nothing but the texts changed in the package: its files, its control file, its name.
        old = self.tmp / "old.udeb"
        old.write_bytes(originals[self.mirror])
        for member in ("debian-binary", "data.tar.xz"):
            self.assertEqual(subprocess.run(["ar", "p", str(self.mirror), member], capture_output=True, check=True).stdout,
                             subprocess.run(["ar", "p", str(old), member], capture_output=True, check=True).stdout, member)
        for query in (["-f"], ["-c"]):
            self.assertEqual(subprocess.run(["dpkg-deb", *query, str(self.mirror)], capture_output=True, check=True).stdout,
                             subprocess.run(["dpkg-deb", *query, str(old)], capture_output=True, check=True).stdout)
        for path in (self.plain, self.bare):
            self.assertEqual(path.read_bytes(), originals[path], "a package whose texts name nothing is the same file")
        # The index holds the package as it now is, in both forms, and Release holds the index.
        index = (self.tree / INDEX / "Packages").read_bytes()
        self.assertEqual(gzip.decompress((self.tree / INDEX / "Packages.gz").read_bytes()), index)
        data = self.mirror.read_bytes()
        stanza = next(s for s in index.decode().split("\n\n") if "Package: mirror-udeb\n" in s)
        for line in (f"Size: {len(data)}", f"MD5sum: {hashlib.md5(data).hexdigest()}", f"SHA1: {hashlib.sha1(data).hexdigest()}",     # noqa: S324
                     f"SHA256: {hashlib.sha256(data).hexdigest()}", f"SHA512: {hashlib.sha512(data).hexdigest()}",
                     "Filename: pool-udeb/main/x/mirror-udeb_1_all.udeb", "Maintainer: Test <test@example.test>"):
            self.assertIn(line, stanza.split("\n"))
        release = (self.tree / "dists/kali-rolling/Release").read_text()
        for rel in ("Packages", "Packages.gz"):
            held = (self.tree / INDEX / rel).read_bytes()
            for new in (hashlib.md5, hashlib.sha1, hashlib.sha256, hashlib.sha512):
                self.assertIn(f" {new(held).hexdigest()} {len(held):16d} main/debian-installer/binary-amd64/{rel}\n", release)
        self.assertIn("Origin: Debian\n", release, "what is no installer text stays")
        other = (self.tree / "dists/kali-rolling/main/binary-amd64/Packages").read_bytes()
        self.assertIn(f" {hashlib.sha256(other).hexdigest()} {len(other):16d} main/binary-amd64/Packages\n", release)
        # A second run finds nothing more to change in the packages and the index.
        shutil.rmtree(self.out)
        self.debrand()
        self.assertEqual([rel for rel in (self.out / ".changed").read_text().split() if rel.startswith(("pool-udeb/", "dists/"))], [])

    def test_each_part_put_back_is_named(self):
        before = self.tmp / "before"
        shutil.copytree(self.tree, before, symlinks=True)
        self.bake()
        self.assertEqual(self.check(self.tree), [])
        mirror, release = "pool-udeb/main/x/mirror-udeb_1_all.udeb", "dists/kali-rolling/Release"

        def put_back(*rels, lists=True):
            tree = self.tmp / "undone"
            shutil.rmtree(tree, True)
            shutil.copytree(self.tree, tree, symlinks=True)
            for rel in rels:
                shutil.copyfile(before / rel, tree / rel)
            if lists:
                for name in ("sha256sum.txt", "md5sum.txt"):
                    (tree / name).unlink()
            return self.check(tree)

        # The package with its old texts, though the index is the old one too: its texts.
        found = put_back(mirror, INDEX + "/Packages", INDEX + "/Packages.gz", release)
        self.assertEqual(len(found), 2 * 5, found)
        self.assertIn("the installer (install/initrd.gz) shows mirror/http/mirror (Description and 1 more) (from mirror-udeb_1_all.udeb) "
                      "with the name of the system the base is built from: Debian archive mirror:", found)
        # The package rewritten, the index not: the installer would refuse the package.
        found = put_back(INDEX + "/Packages", INDEX + "/Packages.gz", release)
        self.assertEqual(found, [f"the installer would refuse {mirror}: it is not what the package index {INDEX} says "
                                 "(Size, MD5sum, SHA1, SHA256, SHA512)"])
        # One form of the index not: the two differ (the installer reads either), and Release is not true for it.
        found = put_back(INDEX + "/Packages.gz")
        self.assertEqual(found, [f"the package index {INDEX}/Packages.gz does not hold what {INDEX}/Packages holds"]
                         + ["dists/kali-rolling/Release: a line for main/debian-installer/binary-amd64/Packages.gz does not match the file"] * 4)
        # Release not: its lines for the index.
        found = put_back(release)
        self.assertEqual(sorted(set(found)), [f"{release}: a line for main/debian-installer/binary-amd64/Packages does not match the file",
                                              f"{release}: a line for main/debian-installer/binary-amd64/Packages.gz does not match the file"])
        self.assertEqual(len(found), 8)
        # A start file with its old texts.
        found = put_back("install/initrd.gz")
        named = [line for line in found if "with the name of the system" in line]
        self.assertEqual(len(named), 4)
        self.assertTrue(all(line.startswith("the installer (install/initrd.gz) shows ") for line in named))
        # The checksum lists: a line for every file the run writes.
        found = put_back(mirror, lists=False)
        for name in ("sha256sum.txt", "md5sum.txt"):
            self.assertIn(f"{name}: the line for ./{mirror} does not match the file", found)
        found = put_back(release, lists=False)
        self.assertIn(f"sha256sum.txt: the line for ./{release} does not match the file", found)

    def test_the_rewriting_itself(self):
        iso = self.iso
        text, changed, left = iso.rewrite_templates(START_TEXTS + "\n" + MIRROR_TEXTS)
        self.assertEqual(changed, 4 + 2 + 2 + 3 + 1 + 2 + 1 + 2 + 1 + 1)
        self.assertEqual(left, [("anna/no_kernel_modules", "Description-hu.UTF-8"),
                                ("partman-partitioning/unknown_label", "Description-lt.UTF-8")])
        self.assertEqual(iso.rewrite_templates(text), (text, 0, left), "a second pass changes nothing")
        self.assertEqual(iso.rewrite_templates(PLAIN_TEXTS), (PLAIN_TEXTS, 0, []))
        # What is no text stays line for line: names of templates, types, what a question fills in, choices.
        other = ("Template:", "Type:", "Default:", "Choices:")
        self.assertEqual([line for line in text.split("\n") if line.startswith(other)],
                         [line for line in (START_TEXTS + "\n" + MIRROR_TEXTS).split("\n") if line.startswith(other)])
        # The name in the scripts the installer's translations write it in, with the spellings met.
        for word in (HINDI, BENGALI, KOREAN, "\u0921\u0947\u0935\u093f\u092f\u0928", "\u0921\u093f\u092c\u093f\u092f\u0928",
                     "\u062f\u0628\u064a\u0627\u0646", "\u062f\u0628\u06cc\u0627\u0646", "\u062f\u06cc\u0628\u0627\u0646",
                     "\u05d3\u05d1\u05d9\u05d0\u05df", "\u0414\u0435\u0431\u0438\u0430\u043d", "\u12f0\u1262\u12eb\u1295",
                     "\u0aa1\u0ac7\u0aac\u0abf\u0aaf\u0aa8", "\u0a21\u0a47\u0a2c\u0a40\u0a05\u0a28", "\u0b9f\u0bbf\u0baa\u0bbf\u0baf\u0ba9\u0bcd",
                     "\u0c21\u0c46\u0c2c\u0c3f\u0c2f\u0c28\u0c4d", "\u0ca1\u0cc6\u0cac\u0cbf\u0caf\u0ca8\u0ccd", "\u0d21\u0d46\u0d2c\u0d3f\u0d2f\u0d28\u0d4d\u200d",
                     "\u178a\u17c1\u1794\u17c0\u1793", "\u0ec0\u0e94\u0e9a\u0ebd\u0e99", "\u0e40\u0e14\u0e40\u0e1a\u0e35\u0e22\u0e19",
                     "\u0f4c\u0f72\u0f0b\u0f56\u0f72\u0f0b\u0f61\u0f71\u0f53"):
            with self.subTest(word=word.encode("unicode_escape").decode()):
                self.assertEqual(iso.names_base("x " + word + " y"), "x " + word + " y")
                self.assertEqual(iso.renamed("x " + word + " y", False), "x Spectranox y", "no sign is left hanging on the Latin name")
        # What is no name of its own: a host, a folder, another name.
        for value in ("deb.debian.org", "/debian/", "debian-tor", "0.debian.pool.ntp.org", "/etc/debian_version"):
            self.assertIsNone(iso.names_base(value, word_only=True), value)
            self.assertIsNotNone(iso.names_base(value), value)
        self.assertEqual(iso.renamed("See http://wiki.debian.org/DebianInstaller/Preseed, or write to debian-boot@lists.debian.org.", True),
                         "See http://wiki.debian.org/DebianInstaller/Preseed, or write to debian-boot@lists.debian.org.",
                         "an address is never made into one that does not exist")
        # A variable the text itself names keeps its small letters; the product's name after "boot" is the name.
        self.assertEqual(iso.renamed('Masukkan media boot Debian; "boot debian", $boot_debian, boot_debian', False),
                         'Masukkan media boot Spectranox; "boot spectranox", $boot_spectranox, boot_spectranox')
        self.assertEqual(iso.renamed("Debian GNU/Linux and DEBIAN, the debian-installer; debian-installer starts", True),
                         "Spectranox and SPECTRANOX, the Spectranox installer; the Spectranox installer starts")

    def test_what_a_language_joins_to_the_name_fits_the_new_name(self):
        import unicodedata
        iso = self.iso
        # Malayalam: the name's last letter also begins the ending joined to it (the
        # possessive, the dative). It stays with the ending, after a hyphen; the name alone
        # (written with a joiner, or before a space) leaves nothing behind.
        for old, new in (("\u0d36\u0d30\u0d3f\u0d2f\u0d3e\u0d2f \u0d21\u0d46\u0d2c\u0d3f\u0d2f\u0d28\u0d4d\u0d31\u0d46 \u0d2a\u0d15\u0d30\u0d4d\u200d\u0d2a\u0d4d\u0d2a\u0d4d", "\u0d36\u0d30\u0d3f\u0d2f\u0d3e\u0d2f Spectranox-\u0d28\u0d4d\u0d31\u0d46 \u0d2a\u0d15\u0d30\u0d4d\u200d\u0d2a\u0d4d\u0d2a\u0d4d"),
                         ("\u0d0e\u0d24\u0d4d\u0d24\u0d3f\u0d2f\u0d4d\u0d15\u0d4d\u0d15\u0d3e\u0d28\u0d4d\u200d \u0d21\u0d46\u0d2c\u0d3f\u0d2f\u0d28\u0d41\u0d4d \u0d38\u0d41\u0d30\u0d15\u0d4d\u0d37\u0d3e\u0d2a\u0d30\u0d2e\u0d3e\u0d2f\u0d24\u0d4d", "\u0d0e\u0d24\u0d4d\u0d24\u0d3f\u0d2f\u0d4d\u0d15\u0d4d\u0d15\u0d3e\u0d28\u0d4d\u200d Spectranox-\u0d28\u0d41\u0d4d \u0d38\u0d41\u0d30\u0d15\u0d4d\u0d37\u0d3e\u0d2a\u0d30\u0d2e\u0d3e\u0d2f\u0d24\u0d4d"),
                         ("\u0d21\u0d46\u0d2c\u0d3f\u0d2f\u0d28\u0d4d\u200d \u0d07\u0d28\u0d4d\u200d\u0d38\u0d4d\u0d31\u0d4d\u0d31\u0d3e\u0d33\u0d31\u0d3f\u0d28\u0d4d\u0d31\u0d46", "Spectranox \u0d07\u0d28\u0d4d\u200d\u0d38\u0d4d\u0d31\u0d4d\u0d31\u0d3e\u0d33\u0d31\u0d3f\u0d28\u0d4d\u0d31\u0d46"),
                         ("\u0d21\u0d46\u0d2c\u0d3f\u0d2f\u0d28\u0d4d\u200d-\u0d07\u0d28\u0d4d\u200d\u0d38\u0d4d\u0d31\u0d4d\u0d31\u0d3e\u0d4b\u0d33\u0d31\u0d3f\u0d28\u0d41\u0d4d", "Spectranox-\u0d07\u0d28\u0d4d\u200d\u0d38\u0d4d\u0d31\u0d4d\u0d31\u0d3e\u0d4b\u0d33\u0d31\u0d3f\u0d28\u0d41\u0d4d"),
                         ("\u0d21\u0d46\u0d2c\u0d3f\u0d2f\u0d28\u0d4d \u0d35\u0d47\u0d23\u0d02", "Spectranox \u0d35\u0d47\u0d23\u0d02"), ("\u0d21\u0d46\u0d2c\u0d3f\u0d2f\u0d7b \u0d35\u0d47\u0d23\u0d02", "Spectranox \u0d35\u0d47\u0d23\u0d02")):
            self.assertEqual(iso.renamed(old, False, "ml"), new)
        # In no script is an ending left that begins with a sign that hangs on the letter
        # before it (the endings met on the run 19 medium, each with its language).
        for lang, old, new in (("ml", "\u0d21\u0d46\u0d2c\u0d3f\u0d2f\u0d28\u0d4d\u0d31\u0d46", "Spectranox-\u0d28\u0d4d\u0d31\u0d46"), ("bn", "\u09a1\u09c7\u09ac\u09bf\u09af\u09bc\u09be\u09a8\u09c7", "Spectranox-\u098f"),
                               ("bn", "\u09a1\u09c7\u09ac\u09bf\u09af\u09bc\u09be\u09a8\u09c7\u09b0", "Spectranox-\u098f\u09b0"), ("bn", "\u09a1\u09c7\u09ac\u09bf\u09af\u09bc\u09be\u09a8\u0995\u09c7", "Spectranox\u0995\u09c7"),
                               ("ta", "\u0b9f\u0bc6\u0baa\u0bbf\u0baf\u0ba9\u0bbf\u0bb2\u0bcd", "Spectranox-\u0b87\u0bb2\u0bcd"), ("ta", "\u0b9f\u0bbf\u0baa\u0bbf\u0baf\u0ba9\u0bc1\u0b95\u0bcd\u0b95\u0bbe\u0ba9", "Spectranox-\u0b89\u0b95\u0bcd\u0b95\u0bbe\u0ba9"),
                               ("kn", "\u0ca1\u0cc6\u0cac\u0cbf\u0caf\u0ca8\u0ccd\u200c\u0c97\u0cc6", "Spectranox\u0c97\u0cc6"), ("kn", "\u0ca1\u0cc6\u0cac\u0cc1\u0caf\u0ca8\u0ccd\u0ca8\u0cb2\u0ccd\u0cb2\u0cbf", "Spectranox\u0ca8\u0cb2\u0ccd\u0cb2\u0cbf"),
                               ("kn", "\u0ca1\u0cc6\u0cac\u0cbf\u0caf\u0ca8\u0ccd\u0c85\u0ca8\u0ccd\u0ca8\u0cc1", "Spectranox\u0c85\u0ca8\u0ccd\u0ca8\u0cc1"), ("mr", "\u0921\u0947\u092c\u093f\u092f\u0928\u092e\u0927\u094d\u092f\u0947", "Spectranox\u092e\u0927\u094d\u092f\u0947"),
                               ("mr", "\u0921\u0947\u092c\u093f\u092f\u0928\u091a\u0940", "Spectranox\u091a\u0940"), ("ne", "\u0921\u0947\u092c\u093f\u092f\u0928\u0938\u0901\u0917", "Spectranox\u0938\u0901\u0917"),
                               ("gu", "\u0aa1\u0ac7\u0aac\u0abf\u0aaf\u0aa8\u0aa8\u0ac0", "Spectranox\u0aa8\u0ac0"), ("te", "\u0c21\u0c46\u0c2c\u0c3f\u0c2f\u0c28\u0c4d-\u0c07\u0c28\u0c4d\u0c38\u0c4d\u0c1f\u0c3e\u0c32\u0c30\u0c4d", "Spectranox-\u0c07\u0c28\u0c4d\u0c38\u0c4d\u0c1f\u0c3e\u0c32\u0c30\u0c4d"),
                               ("pa", "\u0a21\u0a47\u0a2c\u0a40\u0a05\u0a28-\u0a07\u0a70\u0a38\u0a1f\u0a3e\u0a32\u0a30", "Spectranox-\u0a07\u0a70\u0a38\u0a1f\u0a3e\u0a32\u0a30"), ("hi", "\u0921\u0947\u092c\u093f\u092f\u0928-\u0938\u0902\u0938\u094d\u0925\u093e\u092a\u0915", "Spectranox-\u0938\u0902\u0938\u094d\u0925\u093e\u092a\u0915"),
                               ("si", "debian-\u0dc3\u0dca\u0dae\u0dcf\u0db4\u0d9a\u0dba\u0da7", "Spectranox-\u0dc3\u0dca\u0dae\u0dcf\u0db4\u0d9a\u0dba\u0da7")):
            with self.subTest(lang=lang, old=old.encode("unicode_escape").decode()):
                got = iso.renamed("x " + old + " y", False, lang)
                self.assertEqual(got, "x " + new + " y")
                after = got[len("x Spectranox"):].lstrip("-")[0]
                self.assertFalse(unicodedata.category(after).startswith("M") or after in "\u200c\u200d", "an ending that hangs on nothing")
        # "debian-installer" in a translation: the language's own words for the installer
        # where the sentence stays right, the two plain words anywhere else; never a
        # "Spectranox-installer", which reads as a program that does not exist.
        for lang, old, new in (
                ("de", "Diese Version des debian-installers enth\u00e4lt", "Diese Version des Spectranox-Installers enth\u00e4lt"),
                ("de", "Debian-Installer --- Hauptmen\u00fc", "Spectranox-Installer --- Hauptmen\u00fc"),
                ("es", "en esta versi\u00f3n de \u00abdebian-installer\u00bb. Desafortunadamente", "en esta versi\u00f3n del instalador de Spectranox. Desafortunadamente"),
                ("es", "Esta compilaci\u00f3n del \u00abdebian-installer\u00bb no tiene", "Esta compilaci\u00f3n del instalador de Spectranox no tiene"),
                ("ast", "Esta criaci\u00f3n de debian-installer nun incluye", "Esta criaci\u00f3n del instalador Spectranox nun incluye"),
                ("ca", "Aquesta construcci\u00f3 del debian-installer requereix", "Aquesta construcci\u00f3 de l'instal\u00b7lador de Spectranox requereix"),
                ("gl", "Esta versi\u00f3n de debian-installer precisa", "Esta versi\u00f3n do instalador de Spectranox precisa"),
                ("pt", "Esta compila\u00e7\u00e3o do debian-installer necessita", "Esta compila\u00e7\u00e3o do instalador Spectranox necessita"),
                ("pt_BR", "Esta constru\u00e7\u00e3o do debian-installer n\u00e3o inclui", "Esta constru\u00e7\u00e3o do instalador Spectranox n\u00e3o inclui"),
                ("it", "Questa versione di debian-installer necessita", "Questa versione del programma d'installazione Spectranox necessita"),
                ("it", " debian-installer \u00e8 stato compilato", " Il programma d'installazione Spectranox \u00e8 stato compilato"),
                ("ru", "\u0434\u043b\u044f \u0434\u0430\u043d\u043d\u043e\u0439 \u0441\u0431\u043e\u0440\u043a\u0438 debian-installer \u0442\u0440\u0435\u0431\u0443\u0435\u0442\u0441\u044f", "\u0434\u043b\u044f \u0434\u0430\u043d\u043d\u043e\u0439 \u0441\u0431\u043e\u0440\u043a\u0438 \u043f\u0440\u043e\u0433\u0440\u0430\u043c\u043c\u044b \u0443\u0441\u0442\u0430\u043d\u043e\u0432\u043a\u0438 Spectranox \u0442\u0440\u0435\u0431\u0443\u0435\u0442\u0441\u044f"),
                ("ru", "\u0412 \u0434\u0430\u043d\u043d\u043e\u0439 \u0441\u0431\u043e\u0440\u043a\u0435 debian-installer \u043d\u0435 \u0441\u043e\u0434\u0435\u0440\u0436\u0438\u0442\u0441\u044f", "\u0412 \u0434\u0430\u043d\u043d\u043e\u0439 \u0441\u0431\u043e\u0440\u043a\u0435 \u043f\u0440\u043e\u0433\u0440\u0430\u043c\u043c\u044b \u0443\u0441\u0442\u0430\u043d\u043e\u0432\u043a\u0438 Spectranox \u043d\u0435 \u0441\u043e\u0434\u0435\u0440\u0436\u0438\u0442\u0441\u044f"),
                ("be", "\u0413\u044d\u0442\u0430 \u0437\u0431\u043e\u0440\u043a\u0430 debian-installer \u043f\u0430\u0442\u0440\u0430\u0431\u0443\u0435", "\u0413\u044d\u0442\u0430 \u0437\u0431\u043e\u0440\u043a\u0430 \u043f\u0440\u0430\u0433\u0440\u0430\u043c\u044b \u045e\u0441\u0442\u0430\u043b\u044f\u0432\u0430\u043d\u043d\u044f Spectranox \u043f\u0430\u0442\u0440\u0430\u0431\u0443\u0435"),
                ("sk", "Toto zostavenie debian-installer vy\u017eaduje", "Toto zostavenie in\u0161tala\u010dn\u00e9ho programu Spectranoxu vy\u017eaduje"),
                ("sv", "Det h\u00e4r bygget av Debian-installer inkluderar", "Det h\u00e4r bygget av Spectranox installationsprogram inkluderar"),
                ("nb", "Denne utgaven av debian-installer inneholder", "Denne utgaven av Spectranox-installasjonsprogrammet inneholder"),
                ("nn", "Denne utg\u00e5va av debian-installer manglar", "Denne utg\u00e5va av Spectranox-installasjonsprogrammet manglar"),
                ("no", "Denne utgaven av debian-installer inneholder", "Denne utgaven av Spectranox-installasjonsprogrammet inneholder"),
                ("is", "\u00deessi \u00fatg\u00e1fa af debian-installer \u00fearfnast", "\u00deessi \u00fatg\u00e1fa af Spectranox-uppsetningarkerfinu \u00fearfnast"),
                ("fi", "Ohjelman debian-installer t\u00e4m\u00e4 k\u00e4\u00e4nn\u00f6s vaatii", "Spectranoxin asentimen t\u00e4m\u00e4 k\u00e4\u00e4nn\u00f6s vaatii"),
                ("et", "Sellel debian-installer'i kompilatsioonil", "Sellel Spectranoxi paigaldaja kompilatsioonil"),
                ("et", "Selles debian-installeri versioonis", "Selles Spectranoxi paigaldaja versioonis"),
                ("eu", "Debian-installer bertsio honek", "Spectranox instalatzailearen bertsio honek"),
                ("lv", "\u0160ai debian-installer versijai ir", "\u0160ai Spectranox instalatora versijai ir"),
                ("el", "\u03b7 \u03ad\u03ba\u03b4\u03bf\u03c3\u03b7 \u03c4\u03bf\u03c5 debian-installer \u03b4\u03b5\u03bd", "\u03b7 \u03ad\u03ba\u03b4\u03bf\u03c3\u03b7 \u03c4\u03bf\u03c5 \u03b5\u03b3\u03ba\u03b1\u03c4\u03b1\u03c3\u03c4\u03ac\u03c4\u03b7 \u03c4\u03bf\u03c5 Spectranox \u03b4\u03b5\u03bd"),
                ("sq", "Ky p\u00ebrpilim i debian-installer nuk", "Ky p\u00ebrpilim i instaluesit Spectranox nuk"),
                ("cy", "fersiwn hwn o debian-installer yn cynnwys", "fersiwn hwn o'r sefydlydd-Spectranox yn cynnwys"),
                ("hr", "Ovo izdanje debian instalacijskog programa (debian-installera) ne sadr\u017ei", "Ovo izdanje Spectranox instalacijskog programa ne sadr\u017ei"),
                ("sr", "\u041e\u0432\u043e \u0438\u0437\u0434\u0430\u045a\u0435 \u201edebian-installer\u201c-\u0430 \u043d\u0435 \u0441\u0430\u0434\u0440\u0436\u0438", "\u041e\u0432\u043e \u0438\u0437\u0434\u0430\u045a\u0435 Spectranox \u0438\u043d\u0441\u0442\u0430\u043b\u0435\u0440\u0430 \u043d\u0435 \u0441\u0430\u0434\u0440\u0436\u0438"),
                ("tg", "\u0418\u043d \u0441\u043e\u0445\u0442\u0438 debian-installer \u044f\u043a \u0451", "\u0418\u043d \u0441\u043e\u0445\u0442\u0438 \u043d\u0430\u0441\u0431\u043a\u0443\u043d\u0430\u043d\u0434\u0430\u0438 \u043d\u0438\u0437\u043e\u043c\u0438 Spectranox \u044f\u043a \u0451"),
                ("tl", "nitong gawa ng debian-installer ang terminal", "nitong gawa ng Tagaluklok ng Spectranox ang terminal"),
                ("id", "Program debian-installer ini membutuhkan", "Program instalasi Spectranox ini membutuhkan"),
                ("id", "Versi debian-installer ini tidak", "Versi program instalasi Spectranox ini tidak"),
                ("vi", "B\u1ea3n x\u00e2y d\u1ef1ng debian-installer (b\u1ed9 c\u00e0i \u0111\u1eb7t Debian) n\u00e0y", "B\u1ea3n x\u00e2y d\u1ef1ng b\u1ed9 c\u00e0i \u0111\u1eb7t Spectranox n\u00e0y"),
                ("ja", "\u3053\u306e debian-installer \u306e\u30d3\u30eb\u30c9\u306f", "\u3053\u306e Spectranox \u30a4\u30f3\u30b9\u30c8\u30fc\u30e9\u306e\u30d3\u30eb\u30c9\u306f"),
                ("zh_CN", "\u6b64\u7248\u672c\u7684 debian-installer \u9700\u8981\u7ec8\u7aef\u63d2\u4ef6", "\u6b64\u7248\u672c\u7684 Spectranox \u5b89\u88c5\u7a0b\u5e8f\u9700\u8981\u7ec8\u7aef\u63d2\u4ef6"),
                ("zh_TW", "\u9019\u500b\u7248\u672c\u7684 debian-installer \u9700\u8981\u7d42\u7aef\u6a5f\u5916\u639b", "\u9019\u500b\u7248\u672c\u7684 Spectranox \u5b89\u88dd\u7a0b\u5f0f\u9700\u8981\u7d42\u7aef\u6a5f\u5916\u639b"),
                ("ko", "\uc774 debian-installer \ube4c\ub4dc\ub294", "\uc774 Spectranox \uc124\uce58 \ud504\ub85c\uadf8\ub7a8 \ube4c\ub4dc\ub294"),
                ("ko", "\ud604\uc7ac \ubc84\uc804\uc758 debian-installer\ub294 partman-crypt", "\ud604\uc7ac \ubc84\uc804\uc758 Spectranox \uc124\uce58 \ud504\ub85c\uadf8\ub7a8\uc740 partman-crypt"),
                ("pa", "debian-installer \u0a07\u0a38 \u0a2a\u0a48\u0a15\u0a47\u0a1c \u0a35\u0a3f\u0a71\u0a1a", "Spectranox \u0a07\u0a70\u0a38\u0a1f\u0a3e\u0a32\u0a30 \u0a07\u0a38 \u0a2a\u0a48\u0a15\u0a47\u0a1c \u0a35\u0a3f\u0a71\u0a1a"),
                # A language nobody here can write: the two plain words, with what it joined.
                ("cs", "Toto sestaven\u00ed debian-installeru vy\u017eaduje", "Toto sestaven\u00ed Spectranox installeru vy\u017eaduje"),
                ("he", "\u05e9\u05dc debian-installer \u05e6\u05e8\u05d9\u05db\u05d4", "\u05e9\u05dc Spectranox installer \u05e6\u05e8\u05d9\u05db\u05d4"),
                ("ka", "Debian-installer-\u10d8\u10e1 \u10d0\u10db \u10d0\u10d2\u10d4\u10d1\u10d0\u10e1", "Spectranox installer-\u10d8\u10e1 \u10d0\u10db \u10d0\u10d2\u10d4\u10d1\u10d0\u10e1"),
                ("ku", "Ev build a debian-installer (sazkar\u00ea debian) ji", "Ev build a Spectranox installer (sazkar\u00ea Spectranox) ji"),
                ("ug", "debian-installer shell", "Spectranox installer shell"),
                # A sentence built another way than the one looked at: the two plain words too.
                ("it", "Avviare debian-installer adesso", "Avviare Spectranox installer adesso"),
                ("", "debian-installer", "Spectranox installer"),
                # A longer word of the language that only begins so is that word.
                ("nn", "Set inn Debian-installeringsmediet", "Set inn Spectranox-installeringsmediet"),
                ("da", "Debian-installationsprogrammet skal", "Spectranox-installationsprogrammet skal"),
                ("cy", "o'r sefydlydd-debian angen", "o'r sefydlydd-Spectranox angen")):
            with self.subTest(lang=lang, old=old.encode("unicode_escape").decode()):
                got = iso.renamed(old, False, lang)
                self.assertEqual(got, new)
                self.assertNotIn("Spectranox-installer", got.replace("Spectranox-installeringsmediet", ""))
                self.assertEqual(iso.renamed(got, False, lang), got, "a second pass changes nothing")
        # English keeps its own wording, whatever language is named.
        self.assertEqual(iso.renamed("This build of debian-installer does not", True), "This build of the Spectranox installer does not")
        # What a language joins to the name by its sound, or puts before it.
        for lang, old, new in (
                # Korean: the name is read with a vowel at its end, each particle pair has a form for that.
                ("ko", "\ub370\ube44\uc548\uc740 \uc5ec\ub7ec\uac00\uc9c0", "Spectranox\ub294 \uc5ec\ub7ec\uac00\uc9c0"), ("ko", "\ub370\ube44\uc548\uc744 \ub2e4\uc6b4\ub85c\ub4dc\ud560", "Spectranox\ub97c \ub2e4\uc6b4\ub85c\ub4dc\ud560"),
                ("ko", "\ub514\uc2a4\ud06c\ub97c \ub370\ube44\uc548\uc774 \uc0ac\uc6a9\ud558\uae30", "\ub514\uc2a4\ud06c\ub97c Spectranox\uac00 \uc0ac\uc6a9\ud558\uae30"), ("ko", "\ub370\ube44\uc548\uc73c\ub85c \uc790\ub3d9 \ubd80\ud305", "Spectranox\ub85c \uc790\ub3d9 \ubd80\ud305"),
                ("ko", "\ub370\ube44\uc548\uacfc \ud568\uaed8", "Spectranox\uc640 \ud568\uaed8"), ("ko", "Debian\uc744 \uc124\uce58", "Spectranox\ub97c \uc124\uce58"),
                ("ko", "\ub370\ube44\uc548\uc740, \ub370\ube44\uc548\uc744.", "Spectranox\ub294, Spectranox\ub97c."),
                ("ko", "\ub370\ube44\uc548\uc73c\ub85c\ub294 \ubd80\ud305", "Spectranox\ub85c\ub294 \ubd80\ud305"), ("ko", "\ub370\ube44\uc548\uacfc\ub294 \ub2ec\ub9ac", "Spectranox\uc640\ub294 \ub2ec\ub9ac"),
                # The same letter beginning a word written on to the name is no particle.
                ("ko", "\ub370\ube44\uc548\uc774\uc6a9\uc790", "Spectranox\uc774\uc6a9\uc790"),
                # Not a particle of a pair, or no particle at all: as it is.
                ("ko", "\ub370\ube44\uc548\uc5d0\uc11c \uc5b4\ub5bb\uac8c", "Spectranox\uc5d0\uc11c \uc5b4\ub5bb\uac8c"), ("ko", "\ub370\ube44\uc548\ubfd0\uc778 \uac83", "Spectranox\ubfd0\uc778 \uac83"),
                ("ko", "\uc0c8 \ub370\ube44\uc548 \uc2dc\uc2a4\ud15c\uc73c\ub85c", "\uc0c8 Spectranox \uc2dc\uc2a4\ud15c\uc73c\ub85c"),
                ("sk", "zo zrkadla arch\u00edvu s Debianom. In\u00e9 zrkadlo s Debianom,", "zo zrkadla arch\u00edvu so Spectranoxom. In\u00e9 zrkadlo so Spectranoxom,"),
                ("sk", "S Debianom; chybou zrkadla Debianu", "So Spectranoxom; chybou zrkadla Spectranoxu"),
                ("cs", "instala\u010dn\u00ed m\u00e9dium s Debianem, ze kter\u00e9ho", "instala\u010dn\u00ed m\u00e9dium se Spectranoxem, ze kter\u00e9ho"),
                ("cs", "Hlavn\u00ed menu instalace Debianu", "Hlavn\u00ed menu instalace Spectranoxu"),
                ("da", "Inds\u00e6t Debians opstartsmedie", "Inds\u00e6t Spectranox' opstartsmedie"),
                ("da", "Debian-arkivspejlets Debian-system.", "Spectranox-arkivspejlets Spectranox-system."),
                ("sv", "Huvudmeny i Debians installationsprogram", "Huvudmeny i Spectranox installationsprogram"),
                ("sv", "ditt nya Debiansystem", "ditt nya Spectranoxsystem"),
                ("tr", "L\u00fctfen Debian'\u0131n indirilece\u011fi", "L\u00fctfen Spectranox'un indirilece\u011fi"),
                ("tr", "olarak Debian'\u0131 ba\u015flatacak", "olarak Spectranox'u ba\u015flatacak"),
                ("tr", "Debian kurulum program\u0131", "Spectranox kurulum program\u0131"),
                # Serbian in Cyrillic: the name stays in Latin letters, its ending after a hyphen.
                ("sr", "\u043c\u0435\u0434\u0438\u0458 \u0414\u0435\u0431\u0438\u0430\u043d\u0430", "\u043c\u0435\u0434\u0438\u0458 Spectranox-\u0430"), ("sr", "\u043f\u043e\u043a\u0440\u0435\u045b\u0435 \u0443 \u0414\u0435\u0431\u0438\u0430\u043d\u0443?", "\u043f\u043e\u043a\u0440\u0435\u045b\u0435 \u0443 Spectranox-\u0443?"),
                ("sr", "\u043c\u0435\u0434\u0438\u0458\u0430 \u0441\u0430 \u0414\u0435\u0431\u0438\u0430\u043d\u043e\u043c \u043f\u0440\u0435", "\u043c\u0435\u0434\u0438\u0458\u0430 \u0441\u0430 Spectranox-\u043e\u043c \u043f\u0440\u0435"), ("sr", "\u0413\u043b\u0430\u0432\u043d\u0438 \u0438\u0437\u0431\u043e\u0440\u043d\u0438\u043a \u0414\u0435\u0431\u0438\u0430\u043d \u0438\u043d\u0441\u0442\u0430\u043b\u0435\u0440\u0430", "\u0413\u043b\u0430\u0432\u043d\u0438 \u0438\u0437\u0431\u043e\u0440\u043d\u0438\u043a Spectranox \u0438\u043d\u0441\u0442\u0430\u043b\u0435\u0440\u0430"),
                ("sr", "\u0434\u0435\u0431\u0438\u0430\u043d-\u0438\u043d\u0441\u0442\u0430\u043b\u0435\u0440\u0430", "Spectranox-\u0438\u043d\u0441\u0442\u0430\u043b\u0435\u0440\u0430")):
            with self.subTest(lang=lang, old=old.encode("unicode_escape").decode()):
                got = iso.renamed(old, False, lang)
                self.assertEqual(got, new)
                self.assertEqual(iso.renamed(got, False, lang), got, "a second pass changes nothing")
        # The language is the field's own: the same words in another language's field, and in
        # what is no text (a choice, what a question fills in), stay as they are.
        texts = ("Template: x/y\nType: select\nChoices: s Debianom, Debians\nDefault: Debians\nDescription: Debian's menu\n"
                 "Description-sk.UTF-8: Zrkadlo s Debianom\n Program debian-installer.\n"
                 "Description-da.UTF-8: Debians menu\nDescription-sv.UTF-8: Debians meny\nDescription-xx.UTF-8: Debians menu s Debianom\n"
                 "Description-zh_TW.UTF-8: Menu\n \u9019\u500b\u7248\u672c\u7684 debian-installer \u9700\u8981\n"
                 "Description-sr@latin.UTF-8: Debiana\nDescription-ko.UTF-8: \ub370\ube44\uc548\uc744\n")
        text, changed, left = iso.rewrite_templates(texts)
        self.assertEqual((changed, left), (8, []))
        self.assertEqual(iso.template_fields(text)["x/y"], {
            "Type": "select", "Choices": "s Debianom, Debians", "Default": "Debians", "Description": "Spectranox's menu",
            "Description-sk.UTF-8": "Zrkadlo so Spectranoxom\nProgram Spectranox installer.",
            "Description-da.UTF-8": "Spectranox' menu", "Description-sv.UTF-8": "Spectranox meny",
            "Description-xx.UTF-8": "Spectranoxs menu s Spectranoxom",
            "Description-zh_TW.UTF-8": "Menu\n\u9019\u500b\u7248\u672c\u7684 Spectranox \u5b89\u88dd\u7a0b\u5f0f\u9700\u8981",
            "Description-sr@latin.UTF-8": "Spectranoxa", "Description-ko.UTF-8": "Spectranox\ub97c"})
        self.assertEqual(iso.rewrite_templates(text), (text, 0, []), "a second pass changes nothing")
        text.encode("utf-8")

    def test_a_package_is_rebuilt_byte_for_byte_but_for_its_texts(self):
        iso = self.iso
        data = self.mirror.read_bytes()
        new, changed, left = iso.rewrite_package(data)
        self.assertEqual((changed, left), (7, [("partman-partitioning/unknown_label", "Description-lt.UTF-8")]))
        old_members, new_members = iso.ar_members(data), iso.ar_members(new)
        self.assertEqual([m[1] for m in new_members], ["debian-binary", "control.tar.xz", "data.tar.xz"])
        for (old_head, name, old_content), (new_head, _name, new_content) in zip(old_members, new_members):
            self.assertEqual(old_head[:48], new_head[:48], "name, time, owner and mode of each member")
            if name != "control.tar.xz":
                self.assertEqual(old_content, new_content, name)
        self.assertEqual(new_members[1][2][:8], old_members[1][2][:8], "the same compression and integrity check")
        old_tar, new_tar = iso.unpacked("control.tar.xz", old_members[1][2]), iso.unpacked("control.tar.xz", new_members[1][2])
        where_old, where_new = iso.tar_file(old_tar, "templates"), iso.tar_file(new_tar, "templates")
        self.assertEqual(old_tar[:where_old[0]], new_tar[:where_new[0]], "everything before the texts")
        self.assertEqual(old_tar[where_old[1] + (where_old[2] + 511) // 512 * 512:], new_tar[where_new[1] + (where_new[2] + 511) // 512 * 512:],
                         "everything after them")
        self.assertEqual(len(new_tar) % 512, 0)
        # GNU tar reads the archive without a complaint (the header's checksum is true).
        listing = subprocess.run(["tar", "-tvf", "-"], input=new_tar, capture_output=True)
        self.assertEqual((listing.returncode, listing.stderr), (0, b""))
        self.assertEqual(iso.rewrite_package(self.plain.read_bytes()), (None, 0, []))
        self.assertEqual(iso.rewrite_package(self.bare.read_bytes()), (None, 0, []))
        self.assertEqual(iso.rewrite_package(new)[:2], (None, 0), "a rewritten package is left alone")
        with self.assertRaises(iso.Unreadable):
            iso.rewrite_package(b"not a package")

    def test_a_signed_release_or_an_unreadable_index_stops_the_run(self):
        # A package that changes must match its index, or the installer refuses it: where the
        # index cannot be made true the run stops rather than write such a medium.
        write(self.tree / "dists/kali-rolling/Release.gpg", "a signature")
        res = self.run_py(self.tree, self.out, HOME_UI, "1.0")
        self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
        self.assertEqual(res.stderr.strip(), "ERROR: dists/kali-rolling/Release is signed, and the installer's packages with their "
                                             "new texts need new lines in it: this script cannot sign it")
        self.assertFalse((self.out / ".changed").exists())
        (self.tree / "dists/kali-rolling/Release.gpg").unlink()
        write(self.tree / INDEX / "Packages", b"\xff\xfe not text")
        shutil.rmtree(self.out, True)
        res = self.run_py(self.tree, self.out, HOME_UI, "1.0")
        self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
        self.assertIn(f"ERROR: the medium's package index {INDEX}/Packages cannot be read", res.stderr)
        self.assertFalse((self.out / ".changed").exists())
        self.assertIn(f"the medium's package index {INDEX}/Packages cannot be read", self.check(self.tree))

    def test_a_medium_without_a_release_file_or_with_one_form_of_the_index(self):
        (self.tree / "dists/kali-rolling/Release").unlink()
        (self.tree / INDEX / "Packages").unlink()
        tree_lists(self.tree)
        self.bake()
        self.assertEqual(self.check(self.tree), [])
        changed = (self.out / ".changed").read_text().split()
        self.assertEqual([rel for rel in changed if rel.startswith("dists/")], [INDEX + "/Packages.gz"])
        data = self.mirror.read_bytes()
        self.assertIn(f"SHA256: {hashlib.sha256(data).hexdigest()}\n", gzip.decompress((self.tree / INDEX / "Packages.gz").read_bytes()).decode())

    def test_the_build_hook_renames_them_too(self):
        for name in ("sha256sum.txt", "md5sum.txt"):       # live-build makes them after the hooks
            (self.tree / name).unlink()
        write(self.tmp / "chroot/etc/os-release", 'NAME="Spectranox Security OS"\nVERSION_ID="1.0"\n')
        hook = write(self.tmp / "hook", ISO_HOOK.read_text(encoding="utf-8").replace("\r\n", "\n"), 0o755)
        res = subprocess.run(["sh", str(hook)], cwd=self.tree, capture_output=True, text=True, timeout=300,
                             env=dict(ENV, SPECTRANOX_SCRIPTS=str(SCRIPTS), SPECTRANOX_HOME_UI=str(HOME_UI)))
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertEqual(self.check(self.tree), [])
        self.assertEqual(self.texts(self.mirror)["mirror/http/directory"]["Description"].split("\n")[0], "Spectranox archive mirror directory:")
        self.assertEqual(self.texts("install/initrd.gz")["debian-installer/main-menu-title"]["Description"], "Spectranox installer main menu")


class PatchWiringTests(unittest.TestCase):
    """Where the patch runs the two steps: the system's after the build's own changes are back
    and before anything is cleared or signed; the ISO's before the ISO is written, its lists
    made true after the tool that refreshes the boot files' lines, and its check on the new ISO."""

    def setUp(self):
        self.text = PATCH.read_text(encoding="utf-8")

    def test_the_system_step_is_between_the_second_look_and_the_signature(self):
        t = self.text
        second_look = t.index('cat "${KEPT}/restored.txt" >> "${KEPT}/restored-first.txt"')
        step = t.index('python3 "${SCRIPTS}/debrand_image.py" "$SQ" "$HOME_UI"')
        cleared = t.index("clear_leftovers\nclear_new_bytecode")
        signed = t.index("=== [packages 6/8]")
        self.assertLess(second_look, step)
        self.assertLess(step, cleared)
        self.assertLess(cleared, signed)

    def test_the_iso_step_is_before_the_write_and_checked_after_it(self):
        t = self.text
        maps = t.index("\niso_maps\n")
        lists = t.index('python3 "${SECURITY}/iso-checksum-lists.py" --root "$MNT"')
        fixed = t.index('python3 "${SCRIPTS}/debrand_iso.py" --fix-lists')
        written = t.index('xorriso -indev "$BASE_ISO" -outdev "$NEW_ISO"')
        self.assertLess(maps, lists)
        self.assertLess(lists, fixed)
        self.assertLess(fixed, written)
        self.assertIn('"${MAPS[@]}" "${XRM[@]}"', t[written:written + 200])
        check = t[t.index("check_new_image() {"):t.index("iso_maps() {")]
        self.assertIn('debrand_iso.py" --check "$MNT_NEW"', check)


if __name__ == "__main__":
    unittest.main()
