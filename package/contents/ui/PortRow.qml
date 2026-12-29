// One line of the list: mark, title, reason below it, buttons on the right
import QtQuick
import QtQuick.Layouts
import org.kde.plasma.components as PlasmaComponents
import org.kde.kirigami as Kirigami

ColumnLayout {
    id: row
    property string kind: "plain"      // bad | ok | known | plain
    property string title
    property string detail
    property string url
    property string action             // text of the button, empty = none
    property string command            // command that fixes it, empty = no "How to fix"
    property string hint               // another way, shown under the command
    property bool showFix: false
    signal triggered()

    Layout.fillWidth: true
    spacing: Kirigami.Units.smallSpacing

    RowLayout {
        Layout.fillWidth: true
        spacing: Kirigami.Units.smallSpacing

        PlasmaComponents.Label {
            Layout.preferredWidth: Kirigami.Units.gridUnit
            Layout.alignment: Qt.AlignTop
            horizontalAlignment: Text.AlignHCenter
            text: row.kind === "bad" ? "✘" : row.kind === "ok" ? "✔" : "•"
            color: row.kind === "bad" ? Kirigami.Theme.neutralTextColor
                 : row.kind === "ok" ? Kirigami.Theme.positiveTextColor
                 : Kirigami.Theme.disabledTextColor
        }
        ColumnLayout {
            Layout.fillWidth: true
            spacing: 0
            PlasmaComponents.Label {
                Layout.fillWidth: true
                text: row.title
                textFormat: Text.PlainText
                wrapMode: Text.Wrap
                font.bold: row.kind === "bad"
            }
            PlasmaComponents.Label {
                Layout.fillWidth: true
                visible: text !== ""
                text: row.detail
                textFormat: Text.PlainText
                wrapMode: Text.Wrap
                font: Kirigami.Theme.smallFont
                opacity: 0.7
            }
        }
        PlasmaComponents.ToolButton {
            visible: row.url !== ""
            icon.name: "internet-services"
            text: i18n("Open in browser")
            display: PlasmaComponents.AbstractButton.IconOnly
            PlasmaComponents.ToolTip.text: row.url
            PlasmaComponents.ToolTip.visible: hovered
            PlasmaComponents.ToolTip.delay: Kirigami.Units.toolTipDelay
            onClicked: Qt.openUrlExternally(row.url)
        }
        PlasmaComponents.Button {
            visible: row.command !== ""
            text: i18n("How to fix")
            checkable: true
            checked: row.showFix
            onToggled: row.showFix = checked
        }
        PlasmaComponents.Button {
            visible: row.action !== ""
            text: row.action
            onClicked: row.triggered()
        }
    }

    // The widget changes nothing itself: the command is only shown and copied
    Rectangle {
        visible: row.showFix && row.command !== ""
        Layout.fillWidth: true
        Layout.leftMargin: Kirigami.Units.gridUnit
        implicitHeight: fix.implicitHeight + 2 * Kirigami.Units.smallSpacing
        radius: Kirigami.Units.cornerRadius
        color: Qt.alpha(Kirigami.Theme.textColor, 0.07)

        ColumnLayout {
            id: fix
            anchors { left: parent.left; right: parent.right; top: parent.top; margins: Kirigami.Units.smallSpacing }
            spacing: Kirigami.Units.smallSpacing

            RowLayout {
                Layout.fillWidth: true
                PlasmaComponents.Label {
                    Layout.fillWidth: true
                    text: i18n("Run this in a terminal:")
                    font: Kirigami.Theme.smallFont
                    opacity: 0.7
                }
                PlasmaComponents.ToolButton {
                    id: copy
                    property bool done: false
                    icon.name: done ? "dialog-ok-apply" : "edit-copy"
                    text: done ? i18n("Copied") : i18n("Copy")
                    onClicked: { commandText.selectAll(); commandText.copy(); commandText.deselect(); done = true; reset.restart() }
                    Timer { id: reset; interval: 2000; onTriggered: copy.done = false }
                }
            }
            TextEdit {
                id: commandText
                Layout.fillWidth: true
                text: row.command
                textFormat: TextEdit.PlainText
                readOnly: true
                selectByMouse: true
                wrapMode: TextEdit.Wrap
                font.family: "monospace"
                font.pointSize: Kirigami.Theme.smallFont.pointSize
                color: Kirigami.Theme.textColor
                selectionColor: Kirigami.Theme.highlightColor
            }
            PlasmaComponents.Label {
                Layout.fillWidth: true
                visible: text !== ""
                text: row.hint
                textFormat: Text.PlainText
                wrapMode: Text.Wrap
                font: Kirigami.Theme.smallFont
                opacity: 0.7
            }
        }
    }
}
