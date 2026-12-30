# Port Watch

A KDE Plasma 6 widget that shows which ports of this computer can be reached from the network,
and why. Unlike a plain list of listening ports it reads the firewall rules, so a port blocked by
ufw is not reported, and a Docker port that bypasses ufw is.

- **Green shield**: nothing new and nothing unprotected
- **Orange**: a new or unprotected port, or a new AppArmor denial
- **Red**: ufw is off

Click for details, middle click to check now. *Mark as known* stops reporting one item,
*Watch again* takes it back.
*How to fix* shows a command that blocks the port on this computer and copies it; the widget itself changes nothing. A port that needs attention is announced once.

## How it works

`porty` (Python, no dependencies, no root) reads `ss`, `/etc/ufw`, Docker and systemd units that
fill the `DOCKER-USER` chain. The widget runs `porty --json --zaloz` every 2 minutes.
In a terminal, `porty` prints the same overview (in Czech); `porty --help` lists the options.

Known items are kept in `~/.local/state/porty/zname.json`. AppArmor denials are filtered by
`~/.config/apparmor-notify/ignore`.

## Limits

- It reads the configured rules, not the ones loaded in the kernel. `porty --over` checks those through sudo.
- Only ufw is understood, not firewalld or plain nftables.
- A `DOCKER-USER` rule it cannot read counts as missing: rather a false alarm than false calm.

## Translations

English, Chinese (simplified), Czech, Esperanto, French, German, Japanese, Polish, Portuguese and Spanish.
No native speaker has checked them yet, so corrections are welcome: edit the file of your language in `po/` and run
`./build-translations.sh` (it needs gettext). The script also says how to start a new language.

## Install

    ./install.sh

Needs Plasma 6, Python 3, iproute2, ufw and systemd. Docker and AppArmor are optional.
