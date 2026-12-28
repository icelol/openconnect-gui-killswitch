# SPDX-License-Identifier: GPL-2.0-or-later
"""Does this program run at the desktop of a person?

With "everyone" the service listens to the account at the screen from programs
of its desktop only (ServiceUsers::seat in src/ServiceUsers.h). The scenarios
for a Mac that is thrown away open the control socket themselves, and a job of
a build system need not run at a desktop: they ask here first.
"""
import re
import subprocess


def at_desktop(told=None):
    """`told`: what `id -A` says. Without an answer of it: yes, and the service decides."""
    if told is None:
        told = subprocess.run(['/usr/bin/id', '-A'], capture_output=True, text=True, errors='replace').stdout
    flags = re.search(r'^flags=0x([0-9a-f]+)$', told, re.M)
    # The graphics, and not made for a connection over the network.
    return not flags or int(flags.group(1), 16) & 0x1010 == 0x10
