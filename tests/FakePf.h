// SPDX-License-Identifier: GPL-2.0-or-later
// A PF that exists only in memory, shared by the kill switch test programs.
#pragma once
#include "NetworkGuard.h"
#include <QProcess>

namespace {
// The ONLY real PF invocation in these tests is the non-mutating parser (-n).
inline NetworkGuard::Result parse(const QByteArray& input)
{
    QProcess p;
    p.start("/sbin/pfctl", {"-n", "-v", "-a", NetworkGuard::anchor(), "-f", "-"});
    if (!p.waitForStarted())
        return {-1, {}, p.errorString()};
    p.write(input);
    p.closeWriteChannel();
    if (!p.waitForFinished())
        return {-1, {}, "parser timeout"};
    return {p.exitCode(), QString::fromUtf8(p.readAllStandardOutput()),
        QString::fromUtf8(p.readAllStandardError())};
}

struct FakePf {
    QString installed;
    bool enabled = false;
    bool flushFails = false;
    bool loadFails = false;
    bool removeFails = false;
    bool releaseFails = false;
    bool enableFails = false; // "pfctl -E" gives no reference
    bool infoFails = false;   // "pfctl -s info" times out
    bool loadTimesOut = false;      // the rules are taken by the kernel, pfctl itself is killed at its time limit
    bool anchorUnreadable = false;  // "pfctl -a <anchor> -sr" does not answer
    QByteArray refused;             // no rules are taken that contain this
    QString releaseError = "injected release failure";
    QStringList calls;
    QString root = "anchor \"com.apple/*\" all\n";
    QString ciscoRules;
    QString ciscoChildren;

    NetworkGuard::Result operator()(const QStringList& args, const QByteArray& input)
    {
        calls << args.join(' ');
        if (args.contains("-n"))
            return parse(input);
        if (args == QStringList{"-sr"})
            return {0, root, {}};
        if (args == QStringList{"-a", "com.apple", "-s", "Anchors"})
            return {0, "com.apple/100.InternetSharing\n", {}};
        if (args == QStringList{"-a", "cisco.anyconnect.vpn", "-sr"})
            return {0, ciscoRules, {}};
        if (args == QStringList{"-a", "cisco.anyconnect.vpn", "-s", "Anchors"})
            return {0, ciscoChildren, {}};
        if (args == QStringList{"-v", "-s", "Interfaces"})
            return {0, "en0\nlo0 (skip)\nutun0\n", {}};
        if (args == QStringList{"-s", "info"}) {
            if (infoFails)
                return {-1, {}, "pfctl timed out; firewall state must be checked"};
            return {0, enabled ? "Status: Enabled for 0 days" : "Status: Disabled", {}};
        }
        if (args == QStringList{"-a", NetworkGuard::anchor(), "-sr"}) {
            if (anchorUnreadable)
                return {-1, {}, "pfctl timed out; firewall state must be checked"};
            return {0, installed, {}};
        }
        if (args == QStringList{"-E"}) {
            if (enableFails)
                return {1, {}, "injected enable failure"};
            enabled = true;
            return {0, {}, "pf enabled\nToken : 123456\n"};
        }
        if (args == QStringList{"-a", NetworkGuard::anchor(), "-f", "-"}) {
            if ((input.isEmpty() && removeFails) || (!input.isEmpty() && loadFails))
                return {1, {}, "injected load failure"};
            if (!refused.isEmpty() && input.contains(refused))
                return {1, {}, "injected refusal of an exception"};
            const auto parsed = parse(input);
            if (parsed.exitCode == 0)
                installed = parsed.output.trimmed();
            if (!input.isEmpty() && loadTimesOut)
                return {-1, {}, "pfctl timed out; firewall state must be checked"};
            return {parsed.exitCode, {}, parsed.error};
        }
        if (args == QStringList{":prune-states"})
            return {flushFails ? 1 : 0, {}, {}};
        if (args == QStringList{"-X", "123456"}) {
            if (releaseFails)
                return {1, {}, releaseError};
            enabled = false;
            return {0, {}, {}};
        }
        return {1, {}, "unexpected PF invocation"};
    }
};
}
