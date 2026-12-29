// A heading that folds its content
import QtQuick
import QtQuick.Layouts
import org.kde.plasma.components as PlasmaComponents
import org.kde.kirigami as Kirigami

ColumnLayout {
    id: section
    property string title
    property bool open: false
    default property alias content: body.data

    Layout.fillWidth: true
    spacing: Kirigami.Units.smallSpacing

    PlasmaComponents.ToolButton {
        Layout.fillWidth: true
        contentItem: RowLayout {
            spacing: Kirigami.Units.smallSpacing
            Kirigami.Icon {
                Layout.preferredWidth: Kirigami.Units.iconSizes.small
                Layout.preferredHeight: Kirigami.Units.iconSizes.small
                source: section.open ? "arrow-down" : "arrow-right"
            }
            PlasmaComponents.Label {
                Layout.fillWidth: true
                text: section.title
                font.bold: true
                elide: Text.ElideRight
            }
        }
        Accessible.name: section.title
        onClicked: section.open = !section.open
    }
    ColumnLayout {
        id: body
        visible: section.open
        Layout.fillWidth: true
        Layout.leftMargin: Kirigami.Units.smallSpacing
        spacing: Kirigami.Units.smallSpacing
    }
}
