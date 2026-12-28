// SPDX-License-Identifier: GPL-2.0-or-later
// SHA-256 for the whole program: nothing else in it asks Qt for a hash.
//
// A Qt that is built with OpenSSL loads its provider for every hash and unloads
// it afterwards when nobody else holds it. Each time some 9 KB stay behind, and
// every later hash takes longer: a service that hashes on a timer holds
// hundreds of megabytes after some days and stands still for seconds.
#pragma once

#include <QByteArray>
#include <QCryptographicHash>

namespace Digest {

#ifdef OCGUI_COUNT_DIGESTS
inline thread_local int made = 0; // for a test that asks which thread does the work
#endif

inline QByteArray sha256(QByteArrayView data)
{
#ifdef OCGUI_COUNT_DIGESTS
    ++made;
#endif
    // The first one, in whatever thread, holds the provider from then on. Never
    // given back: a thread may still hash while the program ends.
    static const auto* const held = new QCryptographicHash(QCryptographicHash::Sha256);
    Q_UNUSED(held);
    return QCryptographicHash::hash(data, QCryptographicHash::Sha256);
}

} // namespace Digest
