// Port Watch: which ports of this computer can be reached from the network.
// All the work is done by ../code/portwatch.py --json; this only shows it.
// green  = nothing new and nothing unprotected
// orange = a port or an AppArmor denial needs attention
// red    = no firewall
import QtQuick
import QtQuick.Layouts
import QtQuick.Controls as QQC2
import org.kde.plasma.plasmoid
import org.kde.plasma.core as PlasmaCore
import org.kde.plasma.components as PlasmaComponents
import org.kde.plasma.plasma5support as P5Support
import org.kde.kirigami as Kirigami
import org.kde.notification

PlasmoidItem {
    id: root

    // Started through python3, because an installed package loses the executable bit
    readonly property string tool: "python3 -I " + quoted(decodeURIComponent(
        Qt.resolvedUrl("../code/portwatch.py").toString().replace(/^file:\/\//, "")))

    property string health: "pending"      // pending | ok | warn | crit | error
    property string errorText: ""
    property bool running: false
    property bool again: false             // something changed while a check was running
    property real lastRun: 0
    property real now: Date.now()

    property var attention: []             // ports to deal with
    property var visiblePorts: []          // groups {title, detail, kind, id}
    property var blockedPorts: []
    property var localPorts: []
    property var denials: []
    property int knownDenials: 0
    property var marked: []                // {id, title, detail} what the user marked as known
    property bool hasAppArmor: false
    property var warnings: []             // {text, command}
    property var notes: []                // texts that need no action
    property string firewallOff: ""
    property string interfaces: ""
    readonly property int problems: attention.length + denials.length + warnings.length

    function check() {
        if (running) { again = true; return }
        running = true
        exec.connectSource(tool + " --json --init")
    }

    function quoted(s) { return "'" + s.replace(/'/g, "'\\''") + "'" }

    // Process names end up in the id, so it has to be quoted for the shell
    function setKnown(id, known) {
        change.connectSource(tool + (known ? " --known " : " --forget ") + quoted(id))
    }

    function reason(d) {
        const p = d.param
        switch (d.code) {
        case "no_network": return i18n("no network connected")
        case "fw_none": return i18n("no firewall is running")
        case "fw_off": return i18n("%1 is off", p.fw)
        case "fw_unreadable": return i18n("the ufw rules cannot be read")
        case "fw_unknown": return i18n("the nftables rules are not understood")
        case "ufw_no_v6": return i18n("ufw does not cover IPv6")
        case "ufw_base": return i18n("built-in ufw rule")
        case "allowed": {
            const by = p.name ? i18n("allowed in %1 (%2)", p.fw, p.name) : i18n("allowed in %1", p.fw)
            return p.src ? i18n("%1, only from %2", by, p.src) : by
        }
        case "denied": return i18n("denied in %1", p.fw)
        case "blocked": return i18n("blocked by %1", p.by)
        case "default_allow": return i18n("%1 lets everything in by default", p.fw)
        case "docker_open": return i18n("Docker bypasses the firewall and nothing blocks it on %1", p.iface)
        case "docker_silent": return i18n("Docker is running but does not answer, container names are missing")
        case "unknown_rules": return i18np("One DOCKER-USER rule could not be read and is ignored",
                                           "%1 DOCKER-USER rules could not be read and are ignored", p.count)
        }
        return ""
    }
    // The same as a sentence about the whole computer
    function warning(d) {
        switch (d.code) {
        case "fw_none": return i18n("No firewall is running")
        case "fw_off": return i18n("The %1 firewall is off", d.param.fw)
        case "fw_unreadable": return i18n("The ufw rules can only be read by root, so it is not known which ports are blocked")
        case "fw_unknown": return i18n("Port Watch does not understand nftables rules, so it is not known which ports are blocked")
        }
        return reason(d)
    }

    function webUrl(it) {
        if (it.proto !== "tcp") return ""
        const p = it.port
        if (p === 443 || p === 8443) return "https://localhost" + (p === 443 ? "" : ":" + p)
        if (p === 80) return "http://localhost"
        return (p >= 3000 && p < 3100) || (p >= 8000 && p < 9000) || p === 5000 || p === 5173
             ? "http://localhost:" + p : ""
    }

    // Ports of one program with the same reason share a line: "80, 443 tcp", "1716 tcp/udp"
    function group(list) {
        const groups = {}, order = []
        for (const it of list) {
            const key = [it.owner, JSON.stringify(it.reason), it.temporary, it.marked ? it.id : ""].join("|")
            if (!groups[key]) { groups[key] = { first: it, ports: {} }; order.push(key) }
            const ports = groups[key].ports
            if (!ports[it.port]) ports[it.port] = []
            ports[it.port].push(it.proto)
        }
        return order.map(key => {
            const g = groups[key], byProto = {}
            const numbers = Object.keys(g.ports).map(Number).sort((a, b) => a - b)
            for (const n of numbers) {
                const proto = g.ports[n].sort().join("/")
                if (!byProto[proto]) byProto[proto] = []
                byProto[proto].push(n)
            }
            const ports = g.first.temporary && numbers.length > 1
                ? i18np("%1 temporary port", "%1 temporary ports", numbers.length)
                : Object.keys(byProto).map(p => byProto[p].join(", ") + " " + p).join(", ")
            const why = reason(g.first.reason)
            return { title: ports + " · " + g.first.owner,
                     detail: g.first.marked ? i18n("%1 (marked as known)", why) : why,
                     kind: g.first.state !== "network" ? "plain" : g.first.intended ? "ok" : "known",
                     id: g.first.marked ? g.first.id : "" }
        })
    }

    // Everything the user marked as known, also ports that are closed now and AppArmor denials
    function markedRow(m) {
        const date = new Date(m.marked).toLocaleDateString(Qt.locale(), Locale.ShortFormat)
        if (m.kind === "apparmor")
            return { id: m.id, title: "AppArmor · " + m.profile + " · " + m.operation + " " + m.target,
                     detail: i18n("marked on %1", date) }
        return { id: m.id,
                 title: (m.port === "dyn" ? i18n("temporary ports") : m.port) + " " + m.proto + " · " + m.owner,
                 detail: m.present ? i18n("%1, marked on %2", reason(m.reason), date)
                                   : i18n("not there now, marked on %1", date) }
    }

    function read(text, stderr) {
        let d
        try { d = JSON.parse(text) } catch (e) {
            health = "error"
            errorText = stderr.trim() || i18n("The check did not return any result")
            return
        }
        const list = d.ports.filter(it => it.attention).map(it => ({
            id: it.id, url: webUrl(it),
            title: it.port + " " + it.proto + " · " + it.owner,
            // Reported once more when a known port gets more open
            notice: it.changed ? it.id + "|" + it.exposure.join("|") : it.id,
            detail: it.changed ? i18n("more open than before, %1", reason(it.reason))
                  : it.intended ? i18n("new, %1", reason(it.reason)) : reason(it.reason),
            command: it.fix.command,
            hint: it.fix.compose
                ? i18n("Or, if the compose file is yours, publish the port only locally: %1", it.fix.compose) : ""
        }))
        // The same list is not set again: it would close an open "How to fix"
        if (JSON.stringify(list) !== JSON.stringify(attention)) attention = list
        visiblePorts = group(d.ports.filter(it => it.state === "network" && !it.attention))
        blockedPorts = group(d.ports.filter(it => it.state === "blocked"))
        localPorts = group(d.ports.filter(it => it.state === "local"))
        hasAppArmor = d.apparmor !== null
        denials = hasAppArmor ? d.apparmor.new : []
        knownDenials = hasAppArmor ? d.apparmor.known : 0
        marked = d.marked.map(markedRow)
        warnings = d.warnings.map(w => ({ text: warning(w), command: w.fix }))
        notes = d.notes.map(reason)
        firewallOff = d.protected ? "" : warnings[0].text
        interfaces = Object.keys(d.interfaces).join(", ")
        errorText = ""
        health = !d.protected ? "crit" : problems > 0 ? "warn" : "ok"
        announce()
    }

    // Every port is announced once, also across restarts of Plasma
    function announce() {
        if (!Plasmoid.configuration.notify) return
        let done
        try { done = JSON.parse(Plasmoid.configuration.announced) } catch (e) { done = [] }
        const fresh = attention.filter(a => done.indexOf(a.notice) < 0)
        if (fresh.length === 0) return
        Plasmoid.configuration.announced = JSON.stringify(done.concat(fresh.map(a => a.notice)).slice(-200))
        const plain = s => s.replace(/&/g, "&amp;").replace(/</g, "&lt;")
        note.title = i18np("A port is reachable from the network", "%1 ports are reachable from the network", fresh.length)
        note.text = fresh.slice(0, 5).map(a => plain(a.title + ": " + a.detail)).join("<br/>")
        note.sendEvent()
    }

    function headline() {
        switch (health) {
        case "pending": return i18n("Port Watch")
        case "error": return i18n("The check failed")
        case "crit": return firewallOff
        case "ok": return i18n("Nothing unexpected is reachable")
        }
        return i18np("%1 thing needs attention", "%1 things need attention", problems)
    }
    function agoText() {
        if (running) return i18n("Checking…")
        if (!lastRun) return i18n("Not checked yet")
        const m = Math.floor((now - lastRun) / 60000)
        return m < 1 ? i18n("Checked just now") : i18np("Checked %1 minute ago", "Checked %1 minutes ago", m)
    }
    readonly property string stateIcon: health === "ok" ? "security-high"
        : health === "crit" ? "security-low" : "security-medium"
    readonly property bool unsure: health === "pending" || health === "error"

    Plasmoid.icon: stateIcon
    Plasmoid.status: health === "crit" || health === "warn" ? PlasmaCore.Types.ActiveStatus
                                                            : PlasmaCore.Types.PassiveStatus
    toolTipMainText: headline()
    toolTipSubText: health === "error" ? errorText
        : attention.map(a => a.title).concat(warnings.map(w => w.text), [agoText()]).join("\n")
    toolTipTextFormat: Text.PlainText

    onExpandedChanged: {
        now = Date.now()
        if (root.expanded && now - lastRun > 10000) check()
    }

    Notification {
        id: note
        componentName: "plasma_workspace"
        eventId: "notification"
        iconName: "security-medium"
    }

    P5Support.DataSource {
        id: exec
        engine: "executable"
        onNewData: (source, data) => {
            disconnectSource(source)
            root.running = false
            root.lastRun = root.now = Date.now()
            root.read(data["stdout"] || "", data["stderr"] || "")
            if (root.again) { root.again = false; root.check() }
        }
    }
    P5Support.DataSource {
        id: change
        engine: "executable"
        onNewData: (source, data) => {
            disconnectSource(source)
            if (data["exit code"] !== 0) console.warn("Port Watch:", data["stderr"])
            root.check()
        }
    }

    // The first check waits for the network after login
    Timer { interval: 15000; running: true; onTriggered: root.check() }
    Timer {
        interval: Math.max(1, Plasmoid.configuration.intervalMin) * 60000
        running: true; repeat: true
        onTriggered: root.check()
    }
    Timer { interval: 30000; running: root.expanded; repeat: true; onTriggered: root.now = Date.now() }

    compactRepresentation: MouseArea {
        id: compact
        readonly property bool vertical: Plasmoid.formFactor === PlasmaCore.Types.Vertical
        readonly property bool inTray: Plasmoid.containmentDisplayHints & PlasmaCore.Types.ContainmentDrawsPlasmoidHeading
        // In a panel only as long as the icon, however thick the panel is; the tray sets its own size
        readonly property int length: inTray ? -1 : Kirigami.Units.iconSizes.smallMedium + 2 * Kirigami.Units.smallSpacing
        Layout.minimumWidth: vertical ? -1 : length
        Layout.preferredWidth: Layout.minimumWidth
        Layout.maximumWidth: vertical || inTray ? Infinity : length
        Layout.minimumHeight: vertical ? length : -1
        Layout.preferredHeight: Layout.minimumHeight
        Layout.maximumHeight: vertical && !inTray ? length : Infinity
        acceptedButtons: Qt.LeftButton | Qt.MiddleButton
        property bool wasExpanded: false
        onPressed: wasExpanded = root.expanded
        onClicked: mouse => {
            if (mouse.button === Qt.MiddleButton) root.check()
            else root.expanded = !wasExpanded
        }

        Kirigami.Icon {
            id: shield
            anchors.centerIn: parent
            width: Math.min(parent.width, parent.height, compact.inTray ? Infinity : Kirigami.Units.iconSizes.smallMedium)
            height: width
            source: root.stateIcon
            opacity: root.unsure ? 0.4 : 1
        }
        Rectangle {
            visible: root.problems > 0 && !root.unsure
            anchors { right: shield.right; bottom: shield.bottom }
            height: Math.max(shield.height * 0.5, count.implicitHeight)
            width: Math.max(height, count.implicitWidth + 4)
            radius: height / 2
            color: root.health === "crit" ? Kirigami.Theme.negativeTextColor : Kirigami.Theme.neutralTextColor
            Text {
                id: count
                anchors.centerIn: parent
                text: root.problems > 99 ? "99" : root.problems
                font.pixelSize: Math.max(8, shield.height * 0.4)
                font.bold: true
                color: Kirigami.Theme.backgroundColor
            }
        }
    }

    fullRepresentation: ColumnLayout {
        Layout.preferredWidth: Kirigami.Units.gridUnit * 26
        Layout.preferredHeight: Kirigami.Units.gridUnit * 24
        Layout.minimumWidth: Kirigami.Units.gridUnit * 18
        Layout.minimumHeight: Kirigami.Units.gridUnit * 12
        spacing: Kirigami.Units.smallSpacing

        RowLayout {
            Layout.fillWidth: true
            Kirigami.Icon {
                Layout.preferredWidth: Kirigami.Units.iconSizes.medium
                Layout.preferredHeight: Kirigami.Units.iconSizes.medium
                source: root.stateIcon
                opacity: root.unsure ? 0.4 : 1
            }
            ColumnLayout {
                Layout.fillWidth: true
                spacing: 0
                Kirigami.Heading {
                    Layout.fillWidth: true
                    level: 4
                    text: root.headline()
                    elide: Text.ElideRight
                }
                PlasmaComponents.Label {
                    text: root.agoText()
                    font: Kirigami.Theme.smallFont
                    opacity: 0.7
                }
            }
            PlasmaComponents.Button {
                icon.name: "view-refresh"
                text: i18n("Check now")
                enabled: !root.running
                onClicked: root.check()
            }
        }

        Kirigami.Separator { Layout.fillWidth: true }

        PlasmaComponents.ScrollView {
            id: scroll
            Layout.fillWidth: true
            Layout.fillHeight: true
            contentWidth: availableWidth
            QQC2.ScrollBar.horizontal.policy: QQC2.ScrollBar.AlwaysOff

            ColumnLayout {
                width: scroll.availableWidth
                spacing: Kirigami.Units.smallSpacing

                PlasmaComponents.Label {
                    Layout.fillWidth: true
                    visible: root.health === "error"
                    text: root.errorText
                    textFormat: Text.PlainText
                    wrapMode: Text.Wrap
                }
                Repeater {
                    model: root.warnings
                    PortRow {
                        required property var modelData
                        kind: "bad"
                        title: root.health === "crit" && root.warnings.length === 1 ? i18n("Nothing protects the ports below") : modelData.text
                        command: modelData.command
                    }
                }

                Section {
                    visible: !root.unsure
                    open: true
                    title: root.interfaces ? i18n("Visible from the network (%1)", root.interfaces)
                                           : i18n("Visible from the network")
                    Repeater {
                        model: root.attention
                        PortRow {
                            required property var modelData
                            kind: "bad"
                            title: modelData.title
                            detail: modelData.detail
                            url: modelData.url
                            command: modelData.command
                            hint: modelData.hint
                            action: i18n("Mark as known")
                            onTriggered: root.setKnown(modelData.id, true)
                        }
                    }
                    Repeater {
                        model: root.visiblePorts
                        PortRow {
                            required property var modelData
                            kind: modelData.kind
                            title: modelData.title
                            detail: modelData.detail
                            action: modelData.id ? i18n("Watch again") : ""
                            onTriggered: root.setKnown(modelData.id, false)
                        }
                    }
                    PlasmaComponents.Label {
                        visible: root.attention.length + root.visiblePorts.length === 0
                        text: i18n("Nothing")
                        opacity: 0.7
                    }
                }
                Section {
                    visible: root.blockedPorts.length > 0
                    title: i18n("Blocked (%1)", root.blockedPorts.length)
                    Repeater {
                        model: root.blockedPorts
                        PortRow {
                            required property var modelData
                            title: modelData.title
                            detail: modelData.detail
                        }
                    }
                }
                Section {
                    visible: root.localPorts.length > 0
                    title: i18n("This computer only (%1)", root.localPorts.length)
                    Repeater {
                        model: root.localPorts
                        PortRow {
                            required property var modelData
                            title: modelData.title
                            detail: modelData.detail
                        }
                    }
                }
                Section {
                    visible: root.marked.length > 0 && !root.unsure
                    title: i18n("Marked as known (%1)", root.marked.length)
                    Repeater {
                        model: root.marked
                        PortRow {
                            required property var modelData
                            title: modelData.title
                            detail: modelData.detail
                            action: i18n("Watch again")
                            onTriggered: root.setKnown(modelData.id, false)
                        }
                    }
                }
                Repeater {
                    model: root.notes
                    PortRow {
                        required property string modelData
                        title: modelData
                    }
                }
                Section {
                    visible: !root.unsure && root.hasAppArmor
                    open: root.denials.length > 0
                    title: root.denials.length > 0
                        ? i18n("AppArmor: %1 new, %2 known", root.denials.length, root.knownDenials)
                        : i18n("AppArmor: nothing new, %1 known", root.knownDenials)
                    Repeater {
                        model: root.denials
                        PortRow {
                            required property var modelData
                            kind: "bad"
                            title: modelData.profile + " · " + modelData.operation + " " + modelData.target
                            detail: i18n("denied %1×, last on %2", modelData.count, modelData.last)
                            action: i18n("Mark as known")
                            onTriggered: root.setKnown(modelData.id, true)
                        }
                    }
                    PlasmaComponents.Label {
                        visible: root.denials.length === 0
                        text: i18n("Denials of the last 7 days")
                        font: Kirigami.Theme.smallFont
                        opacity: 0.7
                    }
                }
            }
        }
    }
}
