# Port Watch

A KDE Plasma 6 widget that shows which ports of your computer can be reached from the network, and why.

![Port Watch reports a Docker port that bypasses the firewall and shows how to close it](images/hero.png)

A plain list of listening ports does not say what others can really reach. Port Watch also reads the
firewall rules: a port blocked by ufw or firewalld is not reported, and a Docker port that bypasses
the firewall is.

![The three states: green, orange and red](images/states.png)

- **Green**: nothing new and nothing unprotected
- **Orange**: a new or unprotected port, a new AppArmor denial, or rules that cannot be read
- **Red**: no firewall is running

## Using it

Add it to a panel, or to the system tray: right-click the arrow of the tray → *Configure System Tray…* →
*Entries*. There it can stay hidden until something needs attention.

- Click for details, middle click to check now. It checks every 2 minutes by itself (can be changed).
- **How to fix** shows a command that closes the port and copies it. The widget never changes anything itself.
- **Mark as known** stops reporting one item. The section *Marked as known* lists all of them with the date, also
  ports that are closed now and AppArmor denials, and **Watch again** takes one back.
- A known port is reported again when another program opens it, or when it gets more open than it was, for example
  when a rule for one address becomes a rule for everyone.
- Another port of the same program is not reported when the same named firewall rule lets it in as a known port that
  is open. KDE Connect, for example, opens a port of its range for every transfer.
- Each port that needs attention is announced once.

The first check takes the current state as normal, except for unprotected ports. Those are reported right away.

## Requirements

Plasma 6, Python 3, iproute2 and systemd. No root and no Python packages. Docker and AppArmor are optional.

**Debian and Ubuntu:** only root can read the ufw rules there. The widget says so and shows the command that
makes them readable. AppArmor denials are only seen by users who may read the system journal (groups `adm`,
`wheel` or `systemd-journal`).

## Limits

- It reads the configured rules, not the ones loaded in the kernel. `portwatch.py --live` checks those of Docker through sudo.
- It understands ufw, firewalld (zones, services and simple rich rules, not policies) and rules for Docker in the
  `DOCKER-USER` chain. Own nftables or iptables rules are not understood, and it says so.
- Containers of Podman run by root may bypass the firewall too, which it does not recognise.
- What it does not understand counts as reachable: rather a false alarm than false calm.
- It is an overview, not a security audit.

Tested on Plasma 6.8 with ufw and Docker. firewalld support is tested only against sample output, so reports are welcome.

## In a terminal

`package/contents/code/portwatch.py` prints the same overview, `--help` lists the options. `./install.sh` links it as `portwatch`.

Known items are in `~/.local/state/portwatch/known.json`. AppArmor denials can be ignored with regular expressions
in `~/.config/portwatch/apparmor-ignore`, one per line, matched against `profile|operation|target`.

## Install

From the KDE Store: *Add or Manage Widgets* → *Get New*. From source: `./install.sh`.

Tests: `python3 tests/test_portwatch.py`

## Translations

English, Chinese (simplified), Czech, Esperanto, French, German, Japanese, Polish, Portuguese and Spanish.
No native speaker has checked them yet, so corrections are welcome: edit the file of your language in `po/`,
run `./build-translations.sh` (it needs gettext) and open a pull request. The script also says how to start a new language.

## Support

If you like it, you can [buy me a coffee on Ko-fi](https://ko-fi.com/bumprdlik). The widget stays free either way.

## License

GPL-2.0-or-later, see [LICENSE](LICENSE).
