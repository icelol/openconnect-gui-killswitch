#include "VpnProtocolModel.h"

#include "ConnectionWay.h"
#include "common.h"
#include "logger.h"
#include "Lang.h"

VpnProtocolModel::VpnProtocolModel(QObject* parent)
    : QAbstractListModel(parent)
{
    loadProtocols();
}

int VpnProtocolModel::rowCount(const QModelIndex& parent) const
{
    Q_UNUSED(parent);

    return m_protocols.size();
}

QVariant VpnProtocolModel::data(const QModelIndex& index, int role) const
{
    if (!index.isValid()) {
        return QVariant();
    }

    const VpnProtocol protocol = m_protocols.at(index.row());

    switch (role) {
    case Qt::DisplayRole:
        return QVariant{ protocol.prettyName };
    case Qt::ToolTipRole:
        return QVariant{ protocol.description };
    case ROLE_PROTOCOL_NAME:
        return QVariant{ protocol.name };
    }

    return QVariant();
}

unsigned VpnProtocolModel::findIndex(const QString name)
{
    QList<VpnProtocol>::iterator i;

    for (i = this->m_protocols.begin(); i != this->m_protocols.end(); ++i) {
        if ((*i).name.compare(name) == 0) {
            return ((*i).index);
        }
    }

    Logger::instance().addMessage(QObject::tr("Unknown protocol: ") + name);
    return unsigned(ConnectionWay::choices().indexOf(QLatin1String("anyconnect")));
}

void VpnProtocolModel::loadProtocols()
{
    struct oc_vpn_proto* protos = nullptr;
    unsigned i = 0;

    // First what a person chooses from, "automatic" on top; then what the
    // OpenConnect library knows besides, for other equipment.
    for (const auto& choice : ConnectionWay::choices())
        m_protocols.append({ i++, choice, choice == QLatin1String("auto") ? Lang::t("Automatic (recommended)", "Автоматически (рекомендуется)")
            : choice == QLatin1String("anyconnect") ? QStringLiteral("OpenConnect (Cisco AnyConnect)") : ConnectionWay::name(choice),
            ConnectionWay::help(choice) });

    if (openconnect_get_supported_protocols(&protos) >= 0) {
        for (oc_vpn_proto* p = protos; p->name; ++p)
            if (!ConnectionWay::choices().contains(QString::fromUtf8(p->name)))
                m_protocols.append({ i++, p->name, p->pretty_name, p->description });
        openconnect_free_supported_protocols(protos);
    }
}
