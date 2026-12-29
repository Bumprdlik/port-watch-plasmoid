// One line of the list: mark, title, reason below it, buttons on the right
import QtQuick
import QtQuick.Layouts
import org.kde.plasma.components as PlasmaComponents
import org.kde.kirigami as Kirigami

RowLayout {
    id: row
    property string kind: "plain"      // bad | ok | known | plain
    property string title
    property string detail
    property string url
    property string action             // text of the button, empty = none
    signal triggered()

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
        visible: row.action !== ""
        text: row.action
        onClicked: row.triggered()
    }
}
