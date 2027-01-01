#!/bin/bash
# Run 42 on a real start: is everything of tonight there and working?
export DISPLAY=:0 XAUTHORITY=$HOME/.Xauthority PATH=$PATH:/opt/spectranox-tools/bin
echo "## system"; uptime | cut -c1-60; free -m | sed -n 2p; echo "failed units: [$(systemctl --failed --no-legend | awk '{print $2}' | xargs)]"
echo "## tool collections"; spectranox-arsenal collections 2>&1 | head -12
spectranox-arsenal search yara 2>&1 | head -3; spectranox-arsenal info zeek-8.0 2>&1 | head -4
echo "## without sudo"; spectranox-arsenal install xorsearch 2>&1 | tail -1
echo "## fetch a script tool and a python tool (needs the internet)"
s=$(date +%s); sudo -n spectranox-arsenal install xorsearch pdfid.py capa oletools 2>&1 | tail -8; echo "took $(( $(date +%s)-s )) s"
for c in xorsearch pdfid.py capa olevba; do printf "%-12s " $c; command -v $c >/dev/null && { timeout 60 $c --help 2>&1 | head -1 | cut -c1-80; } || echo "NOT ON PATH"; done
spectranox-arsenal status 2>&1 | head -5
echo "## a package tool, asked for by its package name (the system was just started)"; s=$(date +%s); sudo -n spectranox-arsenal install rage 2>&1 | tail -2; echo "took $(( $(date +%s)-s )) s"; command -v rage && rage --version 2>&1 | head -1
ls -ld /opt/spectranox-tools/xorsearch /var/lib/spectranox/arsenal/fetched.json | awk '{print $1, $3, $NF}'
echo "## compartments (real sandbox)"; spectranox-box create t1 --no-network 2>&1 | tail -1; spectranox-box run t1 -- sh -c 'echo inside: user=$(id -un) home=$HOME; ls /home 2>&1 | head -3; touch /etc/x 2>&1 | head -1; ping -c1 -W2 1.1.1.1 >/dev/null 2>&1 && echo NETWORK-REACHABLE || echo no-network' 2>&1 | tail -5
spectranox-box throwaway -- sh -c 'echo throwaway ok; ls $HOME | wc -l' 2>&1 | tail -2; spectranox-box list 2>&1 | tail -3; spectranox-box remove t1 --yes 2>&1 | tail -1
echo "## privacy: all off by default"; spectranox-privacy show 2>&1 | head -16
for u in spectranox-privacy spectranox-wipe-memory spectranox-stick-watch spectranox-usb-lock spectranox-more-software; do printf "%-28s %s / %s\n" $u "$(systemctl is-enabled $u 2>&1)" "$(systemctl is-active $u 2>&1)"; done
echo "## other commands answer"; for c in spectranox-lock spectranox-tor spectranox-mac spectranox-unsafe-browser spectranox-storage spectranox-copy-stick spectranox-wipe-memory spectranox-stick-watch spectranox-usb-lock spectranox-erase spectranox-clean-file spectranox-share spectranox-more-software spectranox-time spectranox-harden spectranox-health spectranox-privacy spectranox-box; do printf "%-28s " $c; timeout 15 $c --help >/dev/null 2>&1; echo "help exit $?"; done
echo "## time zone page files"; ls /etc/polkit-1/rules.d/49-spectranox-timezone.rules /usr/local/lib/spectranox/timezone-name 2>&1 | head -3; timedatectl show -p Timezone
echo "## bug bounty set (other session)"; for c in crtsh dorks wappalyzer subfinder httpx nuclei; do printf "%s:%s " $c "$(command -v $c >/dev/null && echo yes || echo NO)"; done; echo
echo "## errors at start"; journalctl -b -p err --no-pager 2>/dev/null | grep -v -E "VBox|vbox|kernel: (ACPI|platform)" | tail -8 | cut -c1-170
