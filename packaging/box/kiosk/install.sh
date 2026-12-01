#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 SerenIT ApS and Prompted EV
#
# Put the box's side of Sluse into an existing box by hand: the kiosk
# (slice 1), and enrolment and the console (slice 2). Slice 3's image build
# does the same with no person. In the box, from the unpacked bundle:
#
#   sudo bash kiosk/install.sh <the box's desktop user>
#
# The bundle's `bin/sluse-endpoint` and `bin/sluse-console` go to /usr/local. The
# box then gets its VNC secret, keyboard, identity and config from the host
# at every open, with nothing copied in by hand again.
set -euo pipefail
user=${1:?usage: sudo bash install.sh <user>}
id "$user" >/dev/null
here=$(cd "$(dirname "$0")" && pwd)
bundle=$(dirname "$here")
uid=$(id -u "$user"); gid=$(id -g "$user")
home=$(getent passwd "$user" | cut -d: -f6)
[ -x "$bundle/bin/sluse-endpoint" ] || { echo "no $bundle/bin/sluse-endpoint: run this from the unpacked bundle" >&2; exit 1; }

apt-get install -y sway xwayland wayvnc nftables python3 openssh-client
# The box's own pixels in Liberation Sans and Mono (Q4): sway's strip, foot.
apt-get install -y fonts-liberation
# The theme (Q70, kiosk/theme): sway's ground needs swaybg; the colour-scheme
# preference is a GSettings key the desktop portal's GTK backend serves, and
# dconf keeps it. Most come with sway already; named, because the theme
# depends on them.
apt-get install -y swaybg libglib2.0-bin dconf-gsettings-backend xdg-desktop-portal-gtk
# Claude Desktop's keyring (D-045 point 6; see kiosk). Without the
# recommended PAM module, which would start a second daemon at login.
apt-get install -y --no-install-recommends gnome-keyring

install -d /usr/local/libexec/sluse /usr/local/lib/sluse /etc/firefox/policies
install -m 0755 "$here/sluse-bootstrap" "$here/kiosk" "$here/vnc" "$here/home-init" "$here/console-log" "$here/cli" "$here/theme" "$here/chatgpt" "$here/signin-browser" /usr/local/libexec/sluse/
# Firefox opens the web: ChatGPT's package registers itself for http and
# https, and its sign-in opens the default browser, which would then be
# ChatGPT itself. Through signin-browser (D-075): Firefox in a profile made
# for the link and deleted after, so a sign-in's session does not outlive
# its window. Firefox itself after it, the snap's name first.
cat > /usr/share/applications/sluse-signin-browser.desktop <<'DESKTOP'
[Desktop Entry]
Type=Application
Name=Browser
Exec=/usr/local/libexec/sluse/signin-browser %u
NoDisplay=true
MimeType=x-scheme-handler/http;x-scheme-handler/https;text/html;
DESKTOP
install -d /etc/xdg
cat > /etc/xdg/mimeapps.list <<'MIME'
[Default Applications]
x-scheme-handler/http=sluse-signin-browser.desktop;firefox_firefox.desktop;firefox.desktop;
x-scheme-handler/https=sluse-signin-browser.desktop;firefox_firefox.desktop;firefox.desktop;
text/html=sluse-signin-browser.desktop;firefox_firefox.desktop;firefox.desktop;
MIME
install -m 0644 "$here/sway.conf" "$here/vnc.nft" "$here/no-images.lua" /usr/local/lib/sluse/
# Each app's own link scheme (claude://, …), read from the apps installed
# above: Firefox hands it over without asking, since the sign-in browser's
# profile is new each time and asked again every time; and it goes through
# `handoff`, which ends the sign-in browser (first pilot, 2026-12-01).
install -m 0755 "$here/handoff" /usr/local/libexec/sluse/handoff
python3 - "$here/policies.json" <<'PY'
import glob, json, os, re, sys
apps = {}
for f in sorted(glob.glob('/usr/share/applications/*.desktop')):
    if os.path.basename(f).startswith('sluse-'):
        continue
    for s in re.findall(r'x-scheme-handler/([a-z][a-z0-9+.-]*)', open(f, errors='ignore').read()):
        if s not in ('http', 'https', 'mailto', 'file', 'ftp'):
            apps.setdefault(s, f)
p = json.load(open(sys.argv[1]))
p['policies']['Handlers'] = {'schemes': {s: {'action': 'useSystemDefault', 'ask': False} for s in apps}}
p['policies']['Preferences']['security.external_protocol_requires_permission'] = {'Value': False, 'Status': 'locked'}
json.dump(p, open('/etc/firefox/policies/policies.json', 'w'), indent=2)
open('/usr/local/lib/sluse/handoff.list', 'w').write(''.join(f'{s} {f}\n' for s, f in apps.items()))
open('/usr/share/applications/sluse-handoff.desktop', 'w').write(
    '[Desktop Entry]\nType=Application\nName=Open in the app\nExec=/usr/local/libexec/sluse/handoff %u\nNoDisplay=true\n'
    'MimeType=' + ''.join(f'x-scheme-handler/{s};' for s in apps) + '\n')
with open('/etc/xdg/mimeapps.list', 'a') as m:
    m.write(''.join(f'x-scheme-handler/{s}=sluse-handoff.desktop;{os.path.basename(f)};\n' for s, f in apps.items()))
PY
install -m 0755 "$bundle/bin/sluse-endpoint" /usr/local/bin/sluse-endpoint
# The console (D-079); sway starts it (sway.conf).
install -m 0755 "$bundle/bin/sluse-console" /usr/local/libexec/sluse/sluse-console
# The web console's files, from a box installed before 0.3 (D-079).
rm -rf /usr/local/share/sluse/ui /usr/local/libexec/sluse/browser /etc/systemd/system/sluse-console.service

# wayvnc's RSA key, for viewers that speak RSA-AES. Once per box.
install -d -m 0750 -g "$(id -gn "$user")" /var/lib/sluse
if [ ! -f /var/lib/sluse/vnc-rsa.pem ]; then
    ssh-keygen -q -m pem -t rsa -b 3072 -N "" -f /var/lib/sluse/vnc-rsa.pem
    rm -f /var/lib/sluse/vnc-rsa.pem.pub
fi
chgrp "$(id -gn "$user")" /var/lib/sluse/vnc-rsa.pem
chmod 0640 /var/lib/sluse/vnc-rsa.pem

# The box patches itself while the person works (0.4.6, jok, 2026-12-01;
# Q-20): Ubuntu's security fixes and the AI apps' packages from their own
# repositories, read from the sources the apps added above. Five minutes
# after each start, then every four hours; nothing restarted under the
# person (needrestart only lists), no reboot: a fix that needs one takes
# effect at the box's next open.
sites=$(sed -n -e 's#^deb .*https\{0,1\}://\([^/ ]*\).*#\1#p' -e 's#^URIs: *https\{0,1\}://\([^/ ]*\).*#\1#p' \
    /etc/apt/sources.list.d/*.list /etc/apt/sources.list.d/*.sources 2>/dev/null | grep -v 'ubuntu\.com$' | sort -u)
{
    echo 'APT::Periodic::Update-Package-Lists "always";'
    echo 'APT::Periodic::Unattended-Upgrade "always";'
    echo 'Unattended-Upgrade::Automatic-Reboot "false";'
    for s in $sites; do echo "Unattended-Upgrade::Origins-Pattern:: \"site=$s\";"; done
} > /etc/apt/apt.conf.d/52sluse-updates
install -d /etc/needrestart/conf.d
echo "\$nrconf{restart} = 'l'; \$nrconf{kernelhints} = 0; \$nrconf{ucodehints} = 0;" > /etc/needrestart/conf.d/sluse.conf
for t in apt-daily apt-daily-upgrade; do
    install -d "/etc/systemd/system/$t.timer.d"
    printf '[Timer]\nOnCalendar=\nRandomizedDelaySec=0\nOnBootSec=%s\nOnUnitActiveSec=4h\n' \
        "$([ $t = apt-daily ] && echo 5min || echo 7min)" > "/etc/systemd/system/$t.timer.d/sluse.conf"
done

units="sluse-home.service sluse-kiosk.service sluse-vnc.service sluse-firewall.service sluse-bootstrap.service sluse-bootstrap.path sluse-enrol.service sluse-console-log.service"
for u in $units; do
    sed -e "s/@KIOSK_USER@/$user/g" -e "s/@UID@/$uid/g" -e "s/@GID@/$gid/g" -e "s#@HOME@#$home#g" "$here/$u" > "/etc/systemd/system/$u"
done
systemctl daemon-reload
systemctl enable --now sluse-firewall.service sluse-bootstrap.path sluse-kiosk.service
systemctl enable sluse-home.service sluse-vnc.service sluse-enrol.service sluse-bootstrap.service
# The serial console carries the log out and nothing in (D-030): no login
# listens on it, whatever the kernel command line says.
systemctl mask serial-getty@ttyS0.service
# No route out by design (M9, D-035), so wait-online never sees the network
# online and held every boot for its 120 s limit (L1, 2026-10-08). Nothing in
# the box needs more than its own segment, which is up within a second.
systemctl mask systemd-networkd-wait-online.service
systemctl enable sluse-console-log.service
systemctl start sluse-bootstrap.service

# The agent's runtime reaches Sluse through the endpoint, started by the
# runtime itself (--mcp). Each of the three runtimes (D-027 point 3) that is
# installed for this user; Mistral Vibe's is written by `cli` at its launch
# (D-070). Best effort: a runtime's own config format is its
# vendor's, and a failure here is a runtime without Sluse, said below.
# Claude Code's telemetry and error reports (Datadog intake, outside the
# catalog by D-035) switched off where every session reads them and the user's
# settings cannot undo it (code.claude.com/docs/en/managed-settings). Not
# CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC: it also stops the updater, and
# the runtimes update themselves (D-026 point 4); the changelog's fetch from
# raw.githubusercontent.com stays, refused unless the github bundle is on.
install -d /etc/claude-code
cat > /etc/claude-code/managed-settings.json <<'JSON'
{
  "env": {
    "DISABLE_TELEMETRY": "1",
    "DISABLE_ERROR_REPORTING": "1"
  }
}
JSON

mcp="/usr/local/bin/sluse-endpoint --config $home/Sluse/sluse.json --mcp"
as_user() { sudo -u "$user" -H bash -lc "$1"; }
if as_user 'command -v claude' >/dev/null 2>&1; then
    as_user "claude mcp remove --scope user sluse >/dev/null 2>&1; claude mcp add --scope user sluse -- $mcp" \
        || echo "Claude Code: the sluse MCP server was not added" >&2
fi
if as_user 'command -v codex' >/dev/null 2>&1; then
    as_user "codex mcp remove sluse >/dev/null 2>&1; codex mcp add sluse -- $mcp" \
        || echo "Codex: the sluse MCP server was not added" >&2
fi
# ChatGPT's desktop app reads Codex's own config (it is OpenAI's Codex app):
# the sluse server Codex's line above added, or, without the Codex CLI, the
# same table written here.
if [ -x /usr/bin/chatgpt ] && ! as_user "grep -qs '^\[mcp_servers.sluse\]' ~/.codex/config.toml"; then
    as_user "mkdir -p ~/.codex && printf '\n[mcp_servers.sluse]\ncommand = \"/usr/local/bin/sluse-endpoint\"\nargs = [\"--config\", \"%s\", \"--mcp\"]\n' '$home/Sluse/sluse.json' >> ~/.codex/config.toml" \
        || echo "ChatGPT: the sluse MCP server was not added" >&2
fi
if [ -x /usr/bin/claude-desktop ]; then
    install -m 0755 "$here/claude-desktop" /usr/local/bin/claude-desktop
    # Claude Desktop reads local stdio servers from its own config file.
    as_user "python3 - '$home' <<'PY'
import json, os, sys
p = os.path.join(sys.argv[1], '.config/Claude/claude_desktop_config.json')
os.makedirs(os.path.dirname(p), exist_ok=True)
c = json.load(open(p)) if os.path.exists(p) else {}
c.setdefault('mcpServers', {})['sluse'] = {
    'command': '/usr/local/bin/sluse-endpoint',
    'args': ['--config', os.path.join(sys.argv[1], 'Sluse/sluse.json'), '--mcp'],
}
json.dump(c, open(p, 'w'), indent=2)
PY" || echo "Claude Desktop: the sluse MCP server was not added" >&2
fi

# Sluse's install got this far: the build's verdict reads it (user-data.yaml,
# D-063). Before the status below, which fails under pipefail while a unit is
# not running yet.
touch /var/lib/sluse/installed

systemctl --no-pager status sluse-kiosk.service sluse-vnc.service sluse-enrol.service | head -n 30
echo
echo "Installed. At the next open from the host, the box gets its VNC secret,"
echo "its identity and its config, and the console starts on its own."
