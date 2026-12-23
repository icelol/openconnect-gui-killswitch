#!/usr/bin/env python3
"""Destructive networking QA ONLY on a disposable Windows GitHub Actions runner.

Never run this on an employee endpoint. An independent recovery watchdog is
started before ON. It uses the installed runtime's owned-provider recovery.
"""
import ctypes
from ctypes import wintypes
import json
import http.client
import os
import pathlib
import shutil
import socket
import ssl
import subprocess
import sys
import time

assert os.name == 'nt' and os.environ.get('GITHUB_ACTIONS') == 'true' and os.environ.get('RUNNER_OS') == 'Windows', 'Disposable Windows runner required'
assert ctypes.windll.shell32.IsUserAnAdmin(), 'Administrator runner required'
root = pathlib.Path(__file__).resolve().parents[1]
runtime = pathlib.Path(os.environ['ProgramFiles'])/'OpenConnect-GUI-KillSwitch/openconnect-gui.exe'
data = pathlib.Path(os.environ['ProgramData'])/'OpenConnect-GUI-KillSwitch'

def run(*args, timeout=35):
    result = subprocess.run([str(x) for x in args], capture_output=True, text=True, errors='replace', timeout=timeout)
    if result.returncode:
        raise AssertionError('Command failed ('+str(result.returncode)+'): '+pathlib.Path(str(args[0])).name+' '+str(args[1:])+'\n'+result.stdout[-3000:]+'\n'+result.stderr[-3000:])
    return result.stdout

if '--watchdog' in sys.argv:
    marker = pathlib.Path(sys.argv[-1])
    # The marker is written as soon as the test has removed the block for good
    # (or has failed); the updates and removals in between take a few minutes.
    for _ in range(600):
        if marker.exists(): sys.exit(0)
        time.sleep(1)
    subprocess.run([str(runtime), '--recover-killswitch'], timeout=45)
    sys.exit(0)

kernel = ctypes.WinDLL('kernel32', use_last_error=True)
kernel.CreateFileW.argtypes = [wintypes.LPCWSTR,wintypes.DWORD,wintypes.DWORD,ctypes.c_void_p,wintypes.DWORD,wintypes.DWORD,wintypes.HANDLE]
kernel.CreateFileW.restype = wintypes.HANDLE
kernel.PeekNamedPipe.argtypes = [wintypes.HANDLE,ctypes.c_void_p,wintypes.DWORD,ctypes.c_void_p,ctypes.POINTER(wintypes.DWORD),ctypes.c_void_p]
kernel.ReadFile.argtypes = [wintypes.HANDLE,ctypes.c_void_p,wintypes.DWORD,ctypes.POINTER(wintypes.DWORD),ctypes.c_void_p]
kernel.WriteFile.argtypes = kernel.ReadFile.argtypes
kernel.CloseHandle.argtypes = [wintypes.HANDLE]
kernel.OpenEventW.argtypes = [wintypes.DWORD,wintypes.BOOL,wintypes.LPCWSTR]
kernel.OpenEventW.restype = wintypes.HANDLE
ntdll = ctypes.WinDLL('ntdll')
ntdll.NtSuspendProcess.argtypes = [wintypes.HANDLE]

advapi = ctypes.WinDLL('advapi32', use_last_error=True)
advapi.GetSecurityInfo.argtypes = [wintypes.HANDLE,ctypes.c_int,wintypes.DWORD,ctypes.c_void_p,ctypes.c_void_p,
    ctypes.c_void_p,ctypes.c_void_p,ctypes.POINTER(ctypes.c_void_p)]
advapi.GetSecurityInfo.restype = wintypes.DWORD
advapi.ConvertSecurityDescriptorToStringSecurityDescriptorW.argtypes = [ctypes.c_void_p,wintypes.DWORD,wintypes.DWORD,
    ctypes.POINTER(wintypes.LPWSTR),ctypes.c_void_p]

def control_pipe_access():
    """The access list of the control pipe in SDDL form."""
    handle = kernel.CreateFileW(r'\\.\pipe\OpenConnectKillSwitch-control-v1',0x00020000,0,None,3,0,None)
    assert handle != ctypes.c_void_p(-1).value, 'Cannot open the control pipe to read its access list: '+str(ctypes.get_last_error())
    try:
        descriptor = ctypes.c_void_p()
        code = advapi.GetSecurityInfo(handle,6,4,None,None,None,None,ctypes.byref(descriptor)) # SE_KERNEL_OBJECT, DACL
        assert code == 0, 'GetSecurityInfo failed: '+str(code)
        text = wintypes.LPWSTR()
        assert advapi.ConvertSecurityDescriptorToStringSecurityDescriptorW(descriptor,1,4,ctypes.byref(text),None)
        return text.value
    finally:
        kernel.CloseHandle(handle)

def assert_control_pipe_is_closed_to_others(state):
    # Before 1.3.2 the pipe gave Everyone full control (create instances, rewrite the list).
    assert state['service'].get('controlPipeRestricted') is True, 'Service did not restrict its control pipe: '+json.dumps(state['service'])
    access = control_pipe_access()
    for everyone in (';;;WD)', ';;;AN)', ';;;AU)', ';;;BU)', ';;;IU)'):
        assert everyone not in access, 'Control pipe is open to a broad group: '+access
    assert ';;;SY)' in access and ';;;BA)' in access, 'Control pipe lost the service or administrators: '+access
    return access

class Pipe:
    def __init__(self):
        self.handle = kernel.CreateFileW(r'\\.\pipe\OpenConnectKillSwitch-control-v1',0xc0000000,0,None,3,0x00120000,None)
        assert self.handle != ctypes.c_void_p(-1).value, 'Cannot open authenticated control pipe: '+str(ctypes.get_last_error())
        self.buffer=b'';self.serial=0;self.events=[]
    def close(self):
        if self.handle: kernel.CloseHandle(self.handle);self.handle=None
    def read(self, deadline):
        while time.monotonic()<deadline:
            if b'\n' in self.buffer:
                line,self.buffer=self.buffer.split(b'\n',1);return json.loads(line)
            available=wintypes.DWORD()
            if not kernel.PeekNamedPipe(self.handle,None,0,None,ctypes.byref(available),None):
                raise AssertionError('Control pipe closed: '+str(ctypes.get_last_error()))
            if available.value:
                value=ctypes.create_string_buffer(min(available.value,65536));read=wintypes.DWORD()
                assert kernel.ReadFile(self.handle,value,len(value),ctypes.byref(read),None)
                self.buffer+=value.raw[:read.value];assert len(self.buffer)<=65536
            else: time.sleep(.02)
        raise AssertionError('Service response deadline exceeded')
    def request(self, method, params=None, error=False):
        self.serial+=1
        value=(json.dumps({'id':self.serial,'method':method,'params':params or {}})+'\n').encode()
        sent=wintypes.DWORD();assert kernel.WriteFile(self.handle,value,len(value),ctypes.byref(sent),None) and sent.value==len(value)
        deadline=time.monotonic()+8
        while True:
            reply=self.read(deadline)
            if reply.get('id')==self.serial:
                if error: assert reply.get('error'), 'Invalid request was accepted'
                else: assert not reply.get('error'), reply.get('error')
                return reply.get('result',{})
            self.events.append(reply)
    def settled(self, enabled):
        deadline=time.monotonic()+15
        while time.monotonic()<deadline:
            state=self.request('status');fw=state['firewall']
            if not fw['busy'] and fw['verified'] and fw['armed']==enabled and fw['requested']==enabled:
                return state
            if not fw['busy'] and fw['error']: raise AssertionError(fw['error'])
            time.sleep(.1)
        raise AssertionError('Firewall did not reach confirmed state: '+json.dumps(state))

def external(ip='1.1.1.1', port=443):
    try:
        with socket.create_connection((ip,port),timeout=2):return True
    except OSError:return False

def udp_dns():
    # Public, fixed probe with no local hostnames or search suffixes.
    question=b'\x45\x71\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x03one\x03one\x03one\x03one\x00\x00\x01\x00\x01'
    try:
        with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as probe:
            probe.settimeout(2);probe.sendto(question,('1.1.1.1',53))
            reply,peer=probe.recvfrom(2048)
            return peer==('1.1.1.1',53) and reply[:2]==question[:2] and len(reply)>=12
    except OSError:return False

version=(root/'VERSION').read_text().strip()
# The normal installer by its exact name: installers built with a preset
# (...-v<version>-<preset>.exe) lie next to it and are tried at the end.
installer=root/'dist'/('OpenConnect-GUI-KillSwitch-Setup-windows-x64-v'+version+'.exe')
assert installer.is_file(),'Missing installer: '+installer.name
preset_installers=sorted((root/'dist').glob('OpenConnect-GUI-KillSwitch-Setup-windows-x64-v'+version+'-*.exe'))
# The installer and the uninstaller close a running interface with this program.
closer=runtime.parent/'close-interface.exe'
server_list=runtime.parent/'default-servers.json'
# Run the installed GUI with only its packaged runtime, not MSYS2's PATH.
clean={**os.environ,'PATH':str(pathlib.Path(os.environ['SystemRoot'])/'System32')}

def start_interface():
    """Starts the installed interface and waits until the installer can ask it to leave."""
    process=subprocess.Popen([str(runtime)],env=clean)
    deadline=time.monotonic()+30
    while True:
        assert process.poll() is None,'Installed GUI exited at startup'
        event=kernel.OpenEventW(0x00100000,False,'Global\\OpenConnectKillSwitch-interface-quit-'+str(process.pid))
        if event:
            kernel.CloseHandle(event);return process
        assert time.monotonic()<deadline,'The interface did not offer its quit event: '+str(ctypes.get_last_error())
        time.sleep(.2)

def uninstall(timeout=120):
    # Run a byte-identical copy outside the installation directory, as NSIS
    # normally does, so the uninstaller can remove its original executable too.
    copy=root/'build/uninstall-check.exe'
    shutil.copy2(runtime.parent/'Uninstall.exe',copy)
    # NSIS requires _?= to be the final UNQUOTED command-line tail, including
    # spaces. list2cmdline would quote it and make NSIS spawn a background copy.
    # UCRT Python may stringify paths with '/'; NSIS validates drive roots as
    # C:\\, so the _?= argument must use native backslashes.
    command='"'+str(copy).replace('/','\\')+'" /S _?='+str(runtime.parent).replace('/','\\')
    removed=subprocess.run(command,capture_output=True,text=True,errors='replace',timeout=timeout)
    assert removed.returncode==0,'Uninstaller failed ('+str(removed.returncode)+'): '+removed.stderr[-2000:]
    assert not data.exists(),'Uninstall left service data'
    assert not runtime.parent.exists(),'Uninstall left installed runtime files'
    service=subprocess.run(['sc.exe','query','OpenConnectKillSwitch'],capture_output=True,text=True,errors='replace',timeout=10)
    assert service.returncode==1060,'Uninstall left its Windows service: '+service.stdout

report={'platform':sys.getwindowsversion().build,'version':version,
        'commit':os.environ['GITHUB_SHA'],
        'ci_run':'https://github.com/'+os.environ['GITHUB_REPOSITORY']+'/actions/runs/'+os.environ['GITHUB_RUN_ID']}
marker=root/'dist/windows-watchdog-finished'
marker.unlink(missing_ok=True)
watchdog=None;pipe=None;existing=None;fixture=None;gui=None
foreign='OpenConnect-CI-Unrelated-Policy-78196d3a'
try:
    run(installer,'/S',timeout=90)
    run(runtime,'--service-ready') # Production client verifies SCM identity, not just a pipe name.
    pipe=Pipe();state=pipe.settled(False)
    assert state['service']['version']==report['version']
    report['control_pipe_access']=assert_control_pipe_is_closed_to_others(state)
    report['installation_and_authenticated_status']='passed'
    assert not server_list.exists(),'The normal installer installed a list of servers'
    report['normal_installer_carries_no_server_list']='passed'
    pipe.request('firewall',{'enabled':'yes'},error=True)
    pipe.request('connect',{'gateway':'https://vpn.example.net','script':'untrusted.cmd'},error=True)
    # Per-server OpenConnect settings are checked against a fixed table.
    pipe.request('connect',{'gateway':'https://vpn.example.net','options':{'script':'untrusted.cmd'}},error=True)
    pipe.request('connect',{'gateway':'https://vpn.example.net','options':{'mtu':'1300'}},error=True)
    pipe.request('connect',{'gateway':'https://vpn.example.net','options':{'useragent':'x" & calc'}},error=True)
    report['invalid_ipc_requests']='rejected'
    gui=subprocess.Popen([str(runtime)],env=clean)
    time.sleep(3);assert gui.poll() is None,'Installed GUI exited at startup'
    gui.terminate();gui.wait(10);gui=None
    report['packaged_gui_startup']='passed'
    run('powershell.exe','-NoProfile','-NonInteractive','-Command',
        "New-NetFirewallRule -Name '"+foreign+"' -DisplayName 'Unrelated CI rule' -Direction Outbound -Action Block -Protocol TCP -RemoteAddress 192.0.2.123 | Out-Null")
    assert external(), 'External baseline is unavailable'
    ipv6=external('2606:4700:4700::1111')
    udp=udp_dns()
    existing=http.client.HTTPSConnection('1.1.1.1',timeout=3,context=ssl.create_default_context())
    existing.request('GET','/cdn-cgi/trace',headers={'Connection':'keep-alive'})
    reply=existing.getresponse();assert reply.status==200;reply.read()
    assert existing.sock is not None,'Persistent TCP baseline is unavailable'
    watchdog=subprocess.Popen([sys.executable,__file__,'--watchdog',str(marker)])
    pipe.request('firewall',{'enabled':True,'gateway':'https://1.1.1.1'})
    pipe.settled(True)
    assert not external(), 'IPv4 traffic escaped enabled protection'
    if ipv6: assert not external('2606:4700:4700::1111'),'IPv6 traffic escaped enabled protection'
    if udp: assert not udp_dns(),'UDP escaped enabled protection'
    try:
        existing.request('GET','/cdn-cgi/trace',headers={'Connection':'keep-alive'})
        reply=existing.getresponse();reply.read();escaped=True
    except (OSError,http.client.HTTPException):escaped=False
    assert not escaped,'An existing TCP flow escaped reauthorization'
    existing.close();existing=None
    diag=pipe.request('diagnostics')
    assert diag['persistentBlockLayers']==4 and diag['ownedFilterCount']>=21,diag
    report['wfp_ipv4']='blocked'
    report['wfp_ipv6']='blocked' if ipv6 else 'baseline unavailable on hosted runner'
    report['wfp_udp']='blocked' if udp else 'baseline unavailable on hosted runner'
    report['existing_tcp_flow']='blocked after policy change'
    report['wfp_filter_policy']=diag
    pipe.request('firewall',{'enabled':True,'gateway':'https://one.one.one.one'})
    pipe.settled(True);assert not external()
    report['new_gateway_dns_while_blocked']='passed'
    # Connect must still be accepted; an unreachable test gateway can be canceled.
    pipe.request('connect',{'gateway':'https://192.0.2.1','protocol':'anyconnect'})
    pipe.request('disconnect')
    deadline=time.monotonic()+10
    while pipe.request('status')['vpn']['state']!='disconnected':
        assert time.monotonic()<deadline,'Cancel did not finish';time.sleep(.1)
    report['connect_and_cancel_while_blocked']='passed'
    pipe.request('firewall',{'enabled':False});pipe.settled(False)
    assert external(),'OFF did not restore IPv4 access'
    # Run real username/password authentication, CSTP, Wintun address setup,
    # and a bidirectional UDP packet through that adapter, while protection is ON.
    from mock_anyconnect import MockAnyConnect
    fixture=MockAnyConnect(root/'build/windows-fixture',runtime)
    pipe.events.clear()
    pipe.request('firewall',{'enabled':True,'gateway':fixture.url});pipe.settled(True)
    pipe.request('connect',{'gateway':fixture.url,'protocol':'anyconnect','legacyAuth':True,'tls12Only':True,'disableUdp':True,
        'options':{'tcpKeepalive':30,'mtu':1300,'compression':'none','useragent':'AnyConnect Windows 4.10','localHostname':'ci-host'}})
    deadline=time.monotonic()+45
    while True:
        state=pipe.request('status')
        events,pipe.events=pipe.events,[]
        for event in events:
            if event.get('event')=='auth':
                answer='fixture-only' if event.get('secret') else 'ci-user'
                pipe.request('auth',{'challenge':event['challenge'],'accepted':True,'answer':answer})
            elif event.get('event')=='error':raise AssertionError('Fixture VPN: '+event.get('message',''))
        if state['vpn']['state']=='connected':break
        assert time.monotonic()<deadline,'Fixture VPN did not connect: '+json.dumps(state)
        time.sleep(.1)
    assert fixture.authenticated.is_set() and fixture.cstp.is_set()
    assert state['firewall']['tunnel'], 'Connected VPN lacks verified adapter permission'
    # Netsh can return before Windows finishes Duplicate Address Detection.
    # An implicit UDP bind made during that transition can retain the physical
    # source/route even after the VPN address becomes preferred. Use a fresh
    # unbound socket per attempt so normal route/source selection is still
    # tested; never force the VPN address or relax filtering.
    deadline=time.monotonic()+10;last_local=None
    while True:
        try:
            with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as probe:
                probe.settimeout(1)
                probe.sendto(b'OpenConnect Wintun data-path QA',('192.0.2.1',12345))
                last_local=probe.getsockname()
                payload,peer=probe.recvfrom(512);break
        except OSError as error:
            if time.monotonic()>=deadline:
                details=fixture.diagnostics();details['last_local_socket']=last_local
                raise AssertionError('Wintun UDP path: '+json.dumps(details)) from error
            time.sleep(.2)
    assert payload==b'OpenConnect Wintun data-path QA' and peer==('192.0.2.1',12345)
    assert fixture.data.wait(1) and not external(), 'Tunnel or outside routing policy failed'
    report['username_password_cstp_wintun_udp']='passed with local TLS fixture'
    pipe.request('disconnect')
    deadline=time.monotonic()+10
    while pipe.request('status')['vpn']['state']!='disconnected':
        assert time.monotonic()<deadline;time.sleep(.1)
    assert not external(), 'Disconnect removed protection'
    pipe.request('firewall',{'enabled':False});pipe.settled(False)
    fixture.close();fixture=None
    # A fresh ON without a profile must also work.
    pipe.request('firewall',{'enabled':True,'gateway':''});pipe.settled(True)
    assert not external()
    pipe.close();pipe=None
    run(runtime,'--stop-service')
    assert not external(),'Stopping the service removed persistent blocking'
    run(runtime,'--install-service');run(runtime,'--service-ready')
    pipe=Pipe();restarted=pipe.settled(True)
    # Instances the service creates later, and a restarted service, keep the narrow list.
    assert_control_pipe_is_closed_to_others(restarted)
    report['service_restart_preserves_on']='passed'
    # The program that closes a running interface for the installer. It acts
    # only on the interface installed next to it, and never on the service,
    # which is the same executable.
    service_pid=pipe.request('status')['service']['pid']
    idle=subprocess.run([str(closer),str(runtime)],capture_output=True,text=True,errors='replace',timeout=60)
    assert idle.returncode==0,'No interface was running: '+str(idle.returncode)+' '+idle.stdout
    foreign_program=subprocess.run([str(closer),str(pathlib.Path(os.environ['SystemRoot'])/'System32/notepad.exe')],
        capture_output=True,text=True,errors='replace',timeout=60)
    assert foreign_program.returncode==2,'The closing program accepted another program: '+foreign_program.stdout
    gui=start_interface()
    closed=subprocess.run([str(closer),str(runtime)],capture_output=True,text=True,errors='replace',timeout=60)
    assert closed.returncode in (10,11) and 'found=1 left-on-request=1 ended=0' in closed.stdout,str(closed.returncode)+' '+closed.stdout
    assert gui.wait(10)==0,'The interface did not leave by itself: '+str(gui.returncode)
    gui=None
    assert pipe.settled(True)['service']['pid']==service_pid and not external(),'Closing the interface touched the service or the block'
    report['close_interface_on_request']='interface left by itself; service and ON untouched'
    # An open GUI locks its EXE/DLLs. The installer closes it itself and goes
    # on: the interface leaves on request (exit code 0, not ended by force), no
    # question is asked, and the block and the saved ON stay as they were.
    gui=start_interface()
    pipe.close();pipe=None
    run(installer,'/S',timeout=150)
    assert gui.wait(10)==0,'The update ended the interface by force instead of asking it: '+str(gui.returncode)
    gui=None
    run(runtime,'--service-ready')
    pipe=Pipe();pipe.settled(True);assert not external()
    report['upgrade_with_open_gui']='interface closed by the installer; upgraded; ON retained'
    # Kept now: a run that passes removes the program folder, and this log with
    # it, before the copy in `finally`. What the installer did to the open
    # interface (closed it, opened it again) is recorded only there.
    if (runtime.parent/'installer.log').exists():shutil.copy2(runtime.parent/'installer.log',root/'dist/windows-installer.log')
    # Where the runner has a desktop shell the installer opens the interface
    # again; close whatever it opened before the next steps.
    reopened=subprocess.run([str(closer),str(runtime)],capture_output=True,text=True,errors='replace',timeout=60)
    assert reopened.returncode in (0,10,11),str(reopened.returncode)+' '+reopened.stdout
    report['interface_reopened_after_upgrade']='yes' if reopened.returncode else 'no (see windows-installer.log)'
    assert pipe.settled(True) and not external()
    # Execute the actual installer again with ON, retaining blocking and intent.
    pipe.close();pipe=None
    run(installer,'/S',timeout=90)
    pipe=Pipe();pipe.settled(True);assert not external()
    report['installer_upgrade_preserves_on']='passed'
    pipe.close();pipe=None
    run(runtime,'--recover-killswitch',timeout=45)
    run(runtime,'--service-ready')
    pipe=Pipe();pipe.settled(False);assert external()
    report['administrator_recovery']='passed; service restarted with OFF saved'
    pipe.request('firewall',{'enabled':True,'gateway':''});pipe.settled(True)
    assert not external()
    pipe.request('firewall',{'enabled':False});pipe.settled(False)
    assert external();report['explicit_off_restores_network']='passed'
    pipe.request('firewall',{'enabled':True,'gateway':''});pipe.settled(True)
    assert not external()
    pipe.close();pipe=None
    # Removal with a running interface that does not answer (suspended here; a
    # hung one, or a version older than the request, behaves the same): the
    # uninstaller asks, waits a bounded time, ends it and goes on.
    gui=start_interface()
    assert ntdll.NtSuspendProcess(int(gui._handle))==0,'Cannot suspend the interface'
    uninstall()
    assert gui.wait(10)==1,'The suspended interface was not ended by the uninstaller: '+str(gui.returncode)
    gui=None
    report['uninstall_with_open_gui']='unresponsive interface ended by the uninstaller; removed'
    assert external(),'Uninstall did not leave network available'
    run('powershell.exe','-NoProfile','-NonInteractive','-Command',
        "if (!(Get-NetFirewallRule -Name '"+foreign+"' -ErrorAction Stop)) { exit 1 }")
    report['unrelated_firewall_rule']='retained'
    report['uninstall_and_recovery']='passed'
    marker.write_text('network restored')
    # An installer built with a preset installs the list of servers it carries;
    # a list placed next to the installer is used instead of it.
    for preset_installer in preset_installers:
        preset=preset_installer.stem.rsplit('-v'+version+'-',1)[1]
        carried=(root/'presets'/preset/'default-servers.json').read_bytes()
        run(preset_installer,'/S',timeout=150)
        run(runtime,'--service-ready')
        assert server_list.read_bytes()==carried,'The preset installer did not install its list of servers'
        beside=root/'build/preset-check'
        shutil.rmtree(beside,ignore_errors=True);beside.mkdir(parents=True)
        shutil.copy2(preset_installer,beside/preset_installer.name)
        other=b'{"servers":[{"name":"Beside","gateway":"vpn.example.net"}]}'
        (beside/'default-servers.json').write_bytes(other)
        run(beside/preset_installer.name,'/S',timeout=150)
        assert server_list.read_bytes()==other,'A list next to the installer did not win over the carried one'
        uninstall()
        assert external(),'Removing the preset installation did not leave network available'
        report.setdefault('preset_installers',{})[preset]='carried list installed; a list next to the installer wins'
    report['complete']=True
    marker.write_text('complete')
except BaseException:
    if fixture:print('Fixture diagnosis:',json.dumps(fixture.diagnostics()))
    # This runs only in a disposable CI account. Print bounded service/ACL
    # diagnostics without credentials, HTTP bodies or the fixture private key.
    for args in [('sc.exe','query','OpenConnectKillSwitch'),('icacls.exe',str(runtime.parent)),
                 ('powershell.exe','-NoProfile','-NonInteractive','-Command',
                  "Get-NetIPAddress -IPAddress 192.0.2.2 -ErrorAction SilentlyContinue | Format-List; Get-NetRoute -DestinationPrefix '192.0.2.0/24' -ErrorAction SilentlyContinue | Format-List")]:
        try:
            result=subprocess.run(args,capture_output=True,text=True,errors='replace',timeout=20)
            print('CI diagnosis:',pathlib.Path(args[0]).name,result.returncode,result.stdout[-4000:],result.stderr[-4000:])
        except (OSError,subprocess.TimeoutExpired) as error:print(type(error).__name__)
    if (data/'service.log').exists():print((data/'service.log').read_text(errors='replace')[-5000:])
    if (data/'tmp/vpnc.log').exists():print((data/'tmp/vpnc.log').read_text(errors='replace')[-6000:])
    raise
finally:
    if gui and gui.poll() is None:
        gui.terminate();gui.wait(10)
    if fixture:fixture.close()
    if existing:existing.close()
    if pipe:pipe.close()
    if runtime.exists():
        if (runtime.parent/'installer.log').exists():
            shutil.copy2(runtime.parent/'installer.log',root/'dist/windows-installer.log')
        try:run(runtime,'--recover-killswitch',timeout=45)
        except (AssertionError,subprocess.TimeoutExpired) as error:print('Recovery diagnosis:',str(error))
        finally:
            if (data/'service.log').exists():shutil.copy2(data/'service.log',root/'dist/windows-service.log')
    marker.write_text('finished')
    if watchdog:watchdog.wait(5)
    subprocess.run(['powershell.exe','-NoProfile','-NonInteractive','-Command',
        "Remove-NetFirewallRule -Name '"+foreign+"' -ErrorAction SilentlyContinue"],capture_output=True,timeout=15)
    (root/'dist/windows-verification.json').write_text(json.dumps(report,indent=2)+'\n')
print(json.dumps(report,indent=2))
