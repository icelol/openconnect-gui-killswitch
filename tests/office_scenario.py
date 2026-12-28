# SPDX-License-Identifier: GPL-2.0-or-later
"""The mode "block outside the office" with the installed service, the real
firewall and a real network. Part of windows_smoke.py and macos_smoke.py, which
run ONLY on disposable runners: routes are changed and the network is cut off.

The network of the runner plays the office. Public name servers stand for those
of the office, and a record of theirs for one that only the office knows; for
the servers with a key their key is read when the test begins. The way home is
another address of the router and no answer from these servers, while the
rest of the internet stays within reach: what is closed there is closed by the
block. A second connection with a router of its own is the phone somebody plugs
in at the desk.

"host" is the computer:
  request(method, params, error)  one command of the control channel
  stop(), start()                 the service; start() waits until it answers
  forget()                        removes the saved state; the service is stopped
  install(text), remove()         office.json, as an administrator does it
  tool(text)                      output of --office-check for this office.json
  recover(), update()             the recovery command; the installer once more
  reaches(), udp()                is the internet there for an ordinary program?
  fragments()                     do datagrams larger than a packet come back?
  opened()                        how many rules of the firewall let an office through
  phone(), elsewhere()            context managers; they give the name of the
                                  connection and the address of the router
  changeable                      the router makes up its hardware address, as a phone
                                  does: such an office is open only while the service
                                  runs and hears from it, and it is not remembered
  vpn(everything), through_vpn()  a session with a VPN server of the test, a context
                                  manager ("ways": the routes to it that were
                                  made); does an answer come back through it?
"""
import contextlib
import json
import re
import threading
import time

SERVERS = ['1.1.1.1', '1.0.0.1']
RECORD = 'one.one.one.one A 1.1.1.1'
GATEWAY = 'https://1.0.0.1'
WRONG = 'sha256/' + 'A' * 43 + '='


class Scenario:
    def __init__(self, host, report):
        self.host, self.report, self.version, self.keys = host, report, 0, []
        self.changeable = getattr(host, 'changeable', False)
        report['office_behind_a_router_with_a_made_up_address'] = self.changeable

    def policy(self, keys=None, record=RECORD, **more):
        """With "keys" the servers are asked for those and not for the record."""
        self.version += 1
        check = {'servers': [server + ':443' for server in SERVERS], 'keys': keys, 'checkAddress': False} if keys \
            else {'dns': SERVERS, 'records': [record]}
        return json.dumps({'schema': 1, 'version': self.version, **check, **more})

    def until(self, what, condition, seconds=20):
        deadline = time.monotonic() + seconds
        while True:
            state = self.host.request('status')
            if condition(state): return state
            assert time.monotonic() < deadline, what + ' did not happen: ' + json.dumps(state)
            time.sleep(.05)

    def place(self, name, armed, seconds=20, **more):
        def there(state):
            office, firewall = state.get('office', {}), state['firewall']
            return (office.get('place') == name and firewall['armed'] == armed and firewall['verified']
                    and not firewall['error'] and all(office.get(key) == value for key, value in more.items()))
        return self.until('place=' + name + ' armed=' + str(armed) + ' ' + str(more), there, seconds)

    def begin(self, text):
        """A computer that has never seen this office."""
        self.host.stop(); self.host.forget(); self.host.install(text); self.host.start()

    def choose(self, **what):
        self.host.request('office', {'gateway': GATEWAY, **what} if 'mode' in what else what)

    # The rules follow the decision at once, but there is a moment between the two.
    def open(self, message):
        began = time.monotonic()
        while not self.host.reaches(): assert time.monotonic() - began < 1, message
    def closed(self, message):
        began = time.monotonic()
        while self.host.reaches(): assert time.monotonic() - began < 1, message

    def no_exception(self, message): self.until('None of the exceptions left (' + message + ')', lambda state: self.host.opened() == 0, 1)

    def run(self):
        for step in (self.learn_keys, self.nothing_until_chosen, self.under_always, self.exception, self.with_vpn, self.watch,
                     self.other_key, self.managed, self.way_out, self.update, self.gone):
            began = time.monotonic()
            step()
            print('office scenario:', step.__name__, 'passed in %.1f s' % (time.monotonic() - began), flush=True)
        self.report['block_outside_the_office'] = 'passed'

    # The tool for administrators says what a name server knows, and which key a server really has.
    def learn_keys(self):
        self.open('The baseline is not available')
        output = self.host.tool(self.policy())
        assert output.count(' (DNS): the office') == len(SERVERS) and 'Result: this is the office' in output, output
        output = self.host.tool(self.policy(record='one.one.one.one A 10.20.0.80'))
        assert output.count(' (DNS): no proof') == len(SERVERS) and 'Result: this is not the office' in output, output
        output = self.host.tool(self.policy([WRONG]))
        self.keys = sorted(set(re.findall(r'sha256/[A-Za-z0-9+/]{43}=', output)) - {WRONG})
        assert self.keys, 'The check tool showed no key: ' + output
        output = self.host.tool(self.policy(self.keys))
        assert not re.findall(r'sha256/[A-Za-z0-9+/]{43}=', output), 'A pinned key was reported as another one: ' + output

    def nothing_until_chosen(self):
        self.host.request('office', {'mode': 'outside', 'gateway': GATEWAY}, error=True)
        self.begin(self.policy())
        state = self.host.request('status')
        assert state['office']['available'] and state['office']['mode'] == 'never' and not state['office']['place'], state
        assert not state['firewall']['armed'], state
        self.no_exception('An exception is loaded')
        self.open('An office.json alone closed the network')
        with self.host.elsewhere():
            self.open('The other network of this test leads nowhere, so nothing would be proved in it')

    # Whoever has the block "always" on gets the file as well: the service has to
    # find the office through that block, and nobody else gets anywhere.
    def under_always(self):
        self.begin(self.policy())
        self.host.request('office', {'mode': 'always', 'gateway': GATEWAY})
        self.until('always', lambda state: state['firewall']['armed'] and state['firewall']['verified'])
        self.closed('"Always" is open')
        self.host.stop(); self.host.install(self.policy(mode='outside', observe=True)); self.host.start()
        self.place('office', True, observe=True, wouldClose=0)
        self.closed('The trial opened the office')
        self.host.stop(); self.host.install(self.policy(mode='outside')); self.host.start()
        self.place('office', True, waiting=False)
        self.open('The mode did not follow "always"')

    def exception(self):
        udp, fragments = self.host.udp(), self.host.fragments()
        self.choose(mode='outside', method='exception')
        self.place('office', True, fromMemory=False)
        self.until('A rule that lets the office through', lambda state: self.host.opened() > 0, 2)
        self.open('The office is not open')
        if udp: assert self.host.udp(), 'UDP does not work in the office'
        if fragments: assert self.host.fragments(), 'Large datagrams do not work in the office'
        self.report['large_datagrams_in_the_office'] = 'passed' if fragments else 'baseline unavailable on hosted runner'
        # Nothing of this depends on the service, unless the router may be a phone.
        self.host.stop()
        if self.changeable: self.closed('A network that may change unseen is open without the service')
        else: self.open('The office is closed without the service')
        self.host.start()
        if not self.changeable: self.open('The office was closed by the start of the service')
        self.place('office', True)
        self.open('The office is closed after the start of the service')
        # A phone beside the office connection: only the phone stays closed.
        with self.host.phone() as phone:
            state = self.until('The second connection', lambda state: phone in state['office']['closedLinks'])
            assert state['office']['place'] == 'office', state
            self.open('A second connection closed the office')
        self.until('The end of the second connection', lambda state: not state['office']['closedLinks'])
        with self.host.elsewhere():
            self.until('Leaving', lambda state: state['office']['place'] in ('checking', 'outside'), 3)
            self.no_exception('The exception outlived the office')
            self.place('outside', True, 30, why='silent')
            self.closed('Another network is open')
            self.host.stop()
            self.closed('Another network is open without the service')
            self.host.start()
            self.closed('The start of the service opened another network')
        # The way back: known from this morning, open before any server answers.
        self.place('office', True, 30 if self.changeable else 5)
        self.open('Back in the office it stays closed')

    # The VPN works in both networks and through the change to another one, and
    # says nothing about where the computer is. Brought into the office it ends
    # by itself, also when it still works there.
    def with_vpn(self):
        with self.host.vpn(everything=True) as server: # so an answer of a check server can only come past it
            self.place('office', True)
            with self.host.elsewhere() as router:
                self.place('outside', True, 30, why='silent')
                self.until('The way to the VPN server through the router there', lambda state: router in str(server.ways), 20)
                assert self.host.through_vpn(40), 'The VPN did not follow into another network'
            self.place('office', True, 30, fromMemory=False)
            self.until('The end of a VPN taken along', lambda state: state['vpn']['state'] == 'disconnected', 10)
        self.place('office', True)
        self.open('The end of the VPN closed the office')
        # Connected in another network and brought into the office.
        with contextlib.ExitStack() as away:
            away.enter_context(self.host.elsewhere())
            self.place('outside', True, 30, why='silent')
            with self.host.vpn(everything=True):
                away.close()
                began = time.monotonic()
                self.place('office', True, 30, fromMemory=False)
                self.until('The end of a VPN from outside', lambda state: state['vpn']['state'] == 'disconnected', 10)
                self.report['vpn_from_outside_ended_after_s'] = round(time.monotonic() - began, 1)
        self.place('office', True)
        self.open('The end of a VPN from outside closed the office')
        with self.host.vpn(everything=True): # whoever connects in the office wants it there
            time.sleep(4)
            assert self.host.request('status')['vpn']['state'] == 'connected', 'A VPN connected in the office was ended'
            assert self.host.through_vpn(10), 'A VPN connected in the office does not work'
        with self.host.elsewhere():
            self.place('outside', True, 30, why='silent')
            with self.host.vpn(everything=False):
                self.closed('The VPN opened another network')
            self.closed('The end of the VPN opened another network')
            self.place('outside', True)
        self.place('office', True)
        self.open('Back in the office it stays closed')

    def watch(self):
        self.choose(method='watch')
        self.place('office', False)
        self.no_exception('An exception is loaded')
        self.open('Method watch: the office is closed')
        with self.host.phone() as phone:
            self.place('outside', True, 30, why='second-connection', link=phone)
            self.closed('Method watch: a second connection must close everything')
        self.place('office', False)
        self.open('Method watch: still closed without the second connection')
        with self.host.elsewhere():
            self.place('outside', True, 30, why='silent')
            self.closed('Method watch: another network is open')
        self.place('office', False)
        self.host.stop(); self.host.start()
        if not self.changeable: self.open('Method watch: the start of the service closed the office')
        self.place('office', False)
        self.open('Method watch: the office is closed after the start of the service')
        self.choose(method='exception')
        self.place('office', True)
        self.open('Changing the method closed the office')

    def other_key(self):
        self.begin(self.policy([WRONG]))
        self.choose(mode='outside')
        self.place('outside', True, why='other-key')
        self.closed('Another key opened the network')
        self.host.request('open', {'minutes': 1, 'reason': 'portal'})
        self.place('opened', True, openReason='portal')
        self.open('Opened by hand, but closed')
        self.host.request('close')
        self.place('outside', True)
        self.closed('Closed by hand, but open')
        self.host.request('open', {'minutes': 1, 'reason': 'other'})
        self.place('opened', True)
        self.place('outside', True, 75) # the time is up
        self.closed('The time is up, but it is open')
        # The right key arrives in the next file; the service reads it by itself.
        self.host.install(self.policy(self.keys))
        self.place('office', True, 80)
        self.open('The corrected office.json did not open the office')
        for mode, armed in (('always', True), ('never', False)):
            self.host.request('office', {'mode': mode, 'gateway': GATEWAY})
            self.until(mode, lambda state: state['office']['mode'] == mode and state['firewall']['armed'] == armed
                       and state['firewall']['verified'] and not state['firewall']['busy'])
            self.no_exception('An exception is loaded')
            assert self.host.reaches() != armed, mode

    def managed(self):
        # Asked for by the administrator it waits for the first proof ...
        self.begin(self.policy([WRONG], mode='outside', locked=True))
        self.until('The answer with another key', lambda state: state['office']['why'] == 'other-key')
        state = self.host.request('status')
        assert state['office']['waiting'] and not state['firewall']['armed'], state
        self.open('A file that recognises nothing cut the computer off')
        # ... and is in force from then on, whatever the person chooses.
        self.host.stop(); self.host.install(self.policy(self.keys, mode='outside', locked=True)); self.host.start()
        self.place('office', True, waiting=False, locked=True)
        for command, params in (('office', {'mode': 'never'}), ('office', {'method': 'watch'}),
                                ('firewall', {'enabled': True, 'gateway': GATEWAY})):
            self.host.request(command, params, error=True)
        self.open('The managed office is closed')

    # OFF by the recovery command or an older window: everything is open for a
    # day, whatever the network, and the mode is not lost.
    def way_out(self):
        with self.host.elsewhere():
            self.place('outside', True, 30)
            self.host.request('firewall', {'enabled': False})
            state = self.place('opened', False, openReason='support')
            assert 86000 < state['office']['until'] - time.time() < 86500, state
            self.host.stop(); self.host.start()
            self.place('opened', False)
        self.host.request('close')
        self.place('office', True)
        self.host.recover()
        state = self.place('opened', False, openReason='support')
        assert state['office']['mode'] == 'outside', state
        self.open('The recovery command left the network closed')
        self.host.request('close')
        self.place('office', True)
        entries = self.host.request('office-journal')['entries']
        kinds = {entry['event'] for entry in entries}
        assert {'start', 'place', 'proof', 'opened', 'closed', 'policy'} <= kinds, kinds
        self.report['office_journal_entries'] = len(entries)

    def longest_gap(self, action):
        """Runs it and returns for how many seconds the internet was away meanwhile."""
        over, gap, last = threading.Event(), 0.0, time.monotonic()
        def look():
            nonlocal gap, last
            while not over.is_set():
                if self.host.reaches():
                    now = time.monotonic(); gap, last = max(gap, now - last), now
                over.wait(.1)
        watcher = threading.Thread(target=look); watcher.start()
        try: action()
        finally: over.set(); watcher.join()
        return round(max(gap, time.monotonic() - last), 2)

    # The installer over a running mode: not felt in the office, and no way out elsewhere.
    def update(self):
        self.begin(self.policy())
        self.choose(mode='outside')
        self.place('office', True)
        gap = self.report['office_away_during_an_update_s'] = self.longest_gap(self.host.update)
        assert gap < (30 if self.changeable else 6), 'The office was closed for %s s during the update' % gap
        self.place('office', True)
        with self.host.elsewhere():
            self.place('outside', True, 30)
            self.host.update()
            self.closed('The update opened another network')
            self.place('outside', True, 30)
        self.place('office', True)

    def gone(self):
        # As the documents say it is switched off everywhere: by the next file.
        self.host.stop(); self.host.install(self.policy(mode='never')); self.host.start()
        self.until('never', lambda state: state['office']['mode'] == 'never' and not state['firewall']['requested']
                   and not state['firewall']['armed'] and not state['firewall']['busy'])
        self.host.stop(); self.host.remove(); self.host.forget(); self.host.start()
        state = self.host.request('status')
        assert 'office' not in state and not state['firewall']['armed'], state
        self.no_exception('An exception is loaded')
        self.open('Something of the mode was left behind')
