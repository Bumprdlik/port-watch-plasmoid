import QtQuick
import QtQuick.Controls as QQC2
import org.kde.kirigami as Kirigami
import org.kde.kcmutils as KCM

KCM.SimpleKCM {
    property alias cfg_intervalMin: interval.value
    property alias cfg_notify: notify.checked

    Kirigami.FormLayout {
        QQC2.SpinBox {
            id: interval
            Kirigami.FormData.label: i18n("Check every (minutes):")
            from: 1
            to: 120
        }
        QQC2.CheckBox {
            id: notify
            text: i18n("Notify when a port needs attention")
        }
    }
}
