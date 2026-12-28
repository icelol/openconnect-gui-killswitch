#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""What the scenarios for a disposable Mac take for a desktop is what the service takes for one."""
import pathlib
import re
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from mac_session import at_desktop

ROOT = pathlib.Path(__file__).resolve().parents[1]


class MacSessionTest(unittest.TestCase):
    def test_a_session_is_a_desktop_by_the_bits_the_service_reads(self):
        rule = re.search(r'static Seat seat\(quint32 bits\) \{ return \(bits & (0x[0-9a-f]+)\) && !\(bits & (0x[0-9a-f]+)\) \?',
                         (ROOT/'src/ServiceUsers.h').read_text())
        self.assertTrue(rule, 'ServiceUsers::seat() is written another way now')
        graphics, remote = (int(bit, 16) for bit in rule.groups())
        for bits in (0x6030, 0x10, 0, 1, 0x20, 0x1020, 0x1030, 0x7030, 0x4000):
            told = 'auid=501\nmask.success=0xffffffff\nasid=100002\nflags=0x%x\n' % bits
            self.assertEqual(at_desktop(told), bool(bits & graphics) and not bits & remote, hex(bits))

    def test_without_an_answer_the_service_decides(self):
        for told in ('', 'id: illegal option -- A\n', 'auid=501\nasid=100002\n', 'flags=unknown\n'):
            self.assertTrue(at_desktop(told), told)

    @unittest.skipUnless(sys.platform == 'darwin', 'asks macOS')
    def test_this_mac_answers(self):
        self.assertIn(at_desktop(), (True, False))


if __name__ == '__main__':
    unittest.main()
