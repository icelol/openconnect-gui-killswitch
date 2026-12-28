// SPDX-License-Identifier: GPL-2.0-or-later
// The question "is this the office?", asked over one connection.
//
// The company's own name servers know records that nobody outside gets to see.
// They are asked for them over TCP: at home nobody takes a connection to their
// addresses, so the name is not even said there. Whoever builds a network of his
// own with these addresses and names can fake that.
//
// A check server owns a key that exists nowhere else, and that cannot be faked.
// Whoever completes a TLS handshake with that key is that server; names, dates
// and issuers of its certificate mean nothing here. The server then says which
// address it sees, and that has to be the address the connection really has: a
// relay or a second tunnel shows another.
//
// The socket is bound to the connection the question is about: from home the
// same servers could otherwise answer through the VPN.
#pragma once

#include "OfficeTypes.h"

#include <atomic>

namespace Office {

// One server, at most about limitMs. Blocks: call it from a worker thread.
CheckResult check(const Link& link, const CheckServer& server, const Proofs& proofs,
    int limitMs, const std::atomic<bool>* cancelled = nullptr);

// All servers, started one after another with a short distance and running side
// by side. The first proof ends the round. Without one the answer that says
// most is returned: OtherPath, OtherKey, Silent. Takes 2.5 s at most.
CheckResult checkAll(const Link& link, const QList<CheckServer>& servers, const Proofs& proofs,
    const std::atomic<bool>* cancelled = nullptr);

} // namespace Office
