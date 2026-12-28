#!/usr/bin/env python3
"""Destructive networking QA ONLY on a disposable Windows GitHub Actions runner.

Never run this on a computer somebody uses. An independent recovery watchdog is
started before ON. It uses the installed runtime's owned-provider recovery.
"""
import contextlib
import ctypes
from ctypes import wintypes
import json
import http.client
import os
import pathlib
import re
import shutil
import socket
import ssl
import subprocess
import sys
import threading
import time
import winreg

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
    # (or has failed); the updates and removals in between take some minutes.
    for _ in range(1200):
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

def assert_control_pipe_is_closed_to_others(state,everyone_here=True):
    # Before 1.3.2 the pipe gave Everyone full control (create instances, rewrite the list).
    assert state['service'].get('controlPipeRestricted') is True, 'Service did not restrict its control pipe: '+json.dumps(state['service'])
    access = control_pipe_access()
    for everyone in (';;;WD)', ';;;AN)', ';;;AU)', ';;;BU)', ';;;NU)'):
        assert everyone not in access, 'Control pipe is open to a broad group: '+access
    # Whoever has signed in at the computer may read and write, no more; with one account that group is not there.
    here = re.findall(r'\(A;;([^;]*);;;IU\)', access)
    assert len(here)==(1 if everyone_here else 0), 'Control pipe and the choice who controls the service differ: '+access
    assert not any(right in here[0] for right in ('GA','FA','WD','WO')) if here else True, 'Control pipe gives away its access list: '+access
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
# The settings of a company: only a preset or a file next to the installer brings them.
company={name:runtime.parent/name for name in ('default-servers.json','office.json')}
def installed():return {name:file.read_bytes() for name,file in company.items() if file.exists()}
# Run the installed GUI with only its packaged runtime, not MSYS2's PATH.
clean={**os.environ,'PATH':str(pathlib.Path(os.environ['SystemRoot'])/'System32')}

user32 = ctypes.WinDLL('user32', use_last_error=True)
EnumWindowsProc = ctypes.WINFUNCTYPE(wintypes.BOOL,wintypes.HWND,wintypes.LPARAM)
user32.EnumWindows.argtypes = [EnumWindowsProc,wintypes.LPARAM]
user32.IsWindowVisible.argtypes = [wintypes.HWND]
user32.IsIconic.argtypes = [wintypes.HWND]
user32.GetWindowThreadProcessId.argtypes = [wintypes.HWND,ctypes.POINTER(wintypes.DWORD)]
user32.GetWindowTextW.argtypes = [wintypes.HWND,wintypes.LPWSTR,ctypes.c_int]
user32.PostMessageW.argtypes = [wintypes.HWND,wintypes.UINT,wintypes.WPARAM,wintypes.LPARAM]
kernel.OpenProcess.argtypes = [wintypes.DWORD,wintypes.BOOL,wintypes.DWORD]
kernel.OpenProcess.restype = wintypes.HANDLE
kernel.QueryFullProcessImageNameW.argtypes = [wintypes.HANDLE,wintypes.DWORD,wintypes.LPWSTR,ctypes.POINTER(wintypes.DWORD)]

def native(path):
    # UCRT Python may stringify paths with '/'; Windows itself answers with '\\'.
    return str(path).replace('/','\\').lower()

def open_windows():
    """Main windows of the installed interface a person can see now: neither hidden nor minimised."""
    found=[]
    def look(window,_):
        title=ctypes.create_unicode_buffer(256);user32.GetWindowTextW(window,title,256)
        if not title.value or not user32.IsWindowVisible(window) or user32.IsIconic(window):return True
        pid=wintypes.DWORD();user32.GetWindowThreadProcessId(window,ctypes.byref(pid))
        process=kernel.OpenProcess(0x1000,False,pid.value) # PROCESS_QUERY_LIMITED_INFORMATION
        if process:
            path=ctypes.create_unicode_buffer(1024);size=wintypes.DWORD(1024)
            if kernel.QueryFullProcessImageNameW(process,0,path,ctypes.byref(size)) and native(path.value)==native(runtime):
                found.append((pid.value,window,title.value))
            kernel.CloseHandle(process)
        return True
    assert user32.EnumWindows(EnumWindowsProc(look),0),ctypes.get_last_error()
    return found

def window_opens(process,seconds=15):
    deadline=time.monotonic()+seconds
    while time.monotonic()<deadline:
        if any(pid==process.pid for pid,_,_ in open_windows()):return True
        time.sleep(.2)
    return False

def login_item():
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,r'Software\Microsoft\Windows\CurrentVersion\Run',0,winreg.KEY_READ|winreg.KEY_WOW64_64KEY) as key:
        try:return winreg.QueryValueEx(key,'OpenConnectKillSwitch')[0]
        except FileNotFoundError:return None

def switch_login_item_off():
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,r'Software\Microsoft\Windows\CurrentVersion\Run',0,winreg.KEY_SET_VALUE|winreg.KEY_WOW64_64KEY) as key:
        winreg.DeleteValue(key,'OpenConnectKillSwitch')

def only_icon_at_sign_in(value):
    """The application setting, as the interface stores it; None: as if never touched."""
    with winreg.CreateKey(winreg.HKEY_CURRENT_USER,r'Software\OpenConnect-GUI Team\OpenConnect-GUI-KillSwitch\Settings') as key:
        if value is not None:return winreg.SetValueEx(key,'iconOnlyAtSignIn',0,winreg.REG_SZ,'true' if value else 'false')
        try:winreg.DeleteValue(key,'iconOnlyAtSignIn')
        except FileNotFoundError:pass

def forget_registration():
    """What is left when a first installation stops half-way: the program, but no entry of it."""
    if login_item():switch_login_item_off()
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,r'Software\Microsoft\Windows\CurrentVersion\Uninstall',0,winreg.KEY_ALL_ACCESS|winreg.KEY_WOW64_64KEY) as key:
        winreg.DeleteKey(key,'OpenConnectKillSwitch')

desktop_shortcut=pathlib.Path(os.environ['PUBLIC'])/'Desktop/OpenConnect.lnk'

def start_interface(*arguments):
    """Starts the installed interface and waits until the installer can ask it to leave."""
    process=subprocess.Popen([str(runtime),*arguments],env=clean)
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
    assert not desktop_shortcut.exists() and login_item() is None,'Uninstall left its shortcut or login item'
    service=subprocess.run(['sc.exe','query','OpenConnectKillSwitch'],capture_output=True,text=True,errors='replace',timeout=10)
    assert service.returncode==1060,'Uninstall left its Windows service: '+service.stdout

def powershell(command,timeout=60):
    return run('powershell.exe','-NoProfile','-NonInteractive','-Command',"$ErrorActionPreference='Stop';"+command,timeout=timeout)

def as_system(program,argument):
    """The way of a system that manages computers: a task of the system account. Returns the exit code."""
    name='OpenConnect-CI-System-Task-78196d3a'
    # 267009: it runs; 267011: it has not run yet.
    return int(powershell(
        "Register-ScheduledTask "+name+" -Action (New-ScheduledTaskAction -Execute '"+str(program).replace('/','\\')+"' -Argument '"+argument+"')"
        " -User SYSTEM -RunLevel Highest -Force | Out-Null;Start-ScheduledTask "+name+";"
        "do{Start-Sleep -Milliseconds 300;$r=(Get-ScheduledTaskInfo "+name+").LastTaskResult}while($r -in 267009,267011);"
        "Unregister-ScheduledTask "+name+" -Confirm:$false;$r",timeout=150))

def as_another_person(program,argument):
    """The exit code for a person without administrator rights who signs in here. The account lives as long as the question."""
    name='ocgui-ci-78196d3a'
    # The program writes into the same output: the code stands on a line of its own behind that.
    said=powershell(
        "$s=ConvertTo-SecureString ('Aa1!'+[guid]::NewGuid()) -AsPlainText -Force;"
        "New-LocalUser "+name+" -Password $s | Out-Null;"
        "try{Add-LocalGroupMember -SID S-1-5-32-545 -Member "+name+";"
        "$c=New-Object System.Management.Automation.PSCredential(($env:COMPUTERNAME+'\\"+name+"'),$s);"
        "$p=Start-Process -FilePath '"+native(program)+"' -ArgumentList '"+argument+"' -Credential $c -WorkingDirectory $env:SystemRoot -WindowStyle Hidden -PassThru;"
        "$null=$p.Handle;if(-not $p.WaitForExit(60000)){throw 'It does not end'};'exit code '+$p.ExitCode}"
        "finally{Remove-LocalUser "+name+"}",timeout=150)
    code=re.search(r'^exit code (-?\d+)\s*\Z',said,re.M)
    assert code,'No exit code of the other person: '+said[-600:]
    return int(code[1])

def update_over_files_in_use(installer,runtime,run):
    """The old program must not outlive an update because its file was in use for a moment."""
    def held():
        """Nobody can write the program while this handle is open; it can still be started."""
        handle=kernel.CreateFileW(str(runtime).replace('/','\\'),0x80000000,1,None,3,0,None)
        assert handle!=ctypes.c_void_p(-1).value,'The program cannot be held: '+str(ctypes.get_last_error())
        return lambda:kernel.CloseHandle(handle)
    packaged=runtime.read_bytes()
    run(runtime,'--stop-service')
    with open(runtime,'ab') as program:program.write(b'an older one')
    run(runtime,'--install-service');run(runtime,'--service-ready')
    threading.Timer(8,held()).start();began=time.monotonic()
    run(installer,'/S',timeout=150);run(runtime,'--service-ready')
    assert runtime.read_bytes()==packaged,'An update left the old program in place and reported success'
    assert time.monotonic()-began>7,'The program was not held, so nothing is proved'
    # In use for good: an error, and the service is there as before.
    let_go=held()
    try:result=subprocess.run([str(installer),'/S'],timeout=150)
    finally:let_go()
    assert result.returncode,'An update that could not replace the program reported success'
    run(runtime,'--service-ready')

class OfficeHost:
    """The runner as the scenario of tests/office_scenario.py needs it."""
    def __init__(self):
        self.connect()
        # Rules of the Windows firewall stand in for silent servers below.
        powershell('Set-NetFirewallProfile -All -Enabled True')
        # The connection that leads out, its router and its own address.
        self.index,self.router,self.address=powershell(
            "$r=Get-NetRoute -DestinationPrefix 0.0.0.0/0 -AddressFamily IPv4 | Sort-Object {$_.RouteMetric+$_.InterfaceMetric} | Select-Object -First 1;"
            "$a=Get-NetIPAddress -InterfaceIndex $r.InterfaceIndex -AddressFamily IPv4 | Select-Object -First 1;"
            "\"$($r.InterfaceIndex) $($r.NextHop) $($a.IPAddress)\"").split()
        # The router of a virtual network makes up its hardware address, as a phone
        # does that shares its connection, and behind such a one the office is held
        # on a short leash. Whether that address matters to the network of the
        # runner shows by trying: with one of a factory it is an ordinary office.
        hardware=powershell("(Get-NetNeighbor -InterfaceIndex "+self.index+" -IPAddress "+self.router+").LinkLayerAddress").strip()
        self.changeable=bool(int(hardware[:2],16)&2)
        if self.changeable:
            router="-InterfaceIndex "+self.index+" -IPAddress "+self.router
            powershell("Remove-NetNeighbor "+router+" -Confirm:$false;New-NetNeighbor "+router+" -LinkLayerAddress 00-00-5E-00-53-01 -State Permanent -PolicyStore ActiveStore | Out-Null")
            time.sleep(1);self.changeable=not(external() and external('1.0.0.1') and external('8.8.8.8'))
            if self.changeable:
                powershell("Remove-NetNeighbor "+router+" -Confirm:$false");time.sleep(1)
                assert external(),'The network of the runner did not come back'
        print('office scenario: the router of the runner has the hardware address',hardware,
              'and is taken for a phone' if self.changeable else 'and is an ordinary one here',flush=True)
    def connect(self):
        # The service hangs up on whoever says nothing in the first seconds.
        self.pipe=Pipe();self.pipe.request('status')
    def request(self,method,params=None,error=False):return self.pipe.request(method,params,error)
    def close(self):
        if self.pipe:self.pipe.close();self.pipe=None
    def stop(self):
        self.close();run(runtime,'--stop-service')
    def start(self):
        run(runtime,'--install-service');run(runtime,'--service-ready');self.connect()
    def recover(self):
        self.close();run(runtime,'--recover-killswitch',timeout=45);run(runtime,'--service-ready');self.connect()
    def update(self):
        self.close();run(installer,'/S',timeout=150);run(runtime,'--service-ready');self.connect()
    def forget(self):
        for name in ('office-state.json','office-journal.jsonl','office-journal.1.jsonl','office-suspended'):(data/name).unlink(missing_ok=True)
    def written(self,text):
        file=root/'build/office-check.json';file.write_text(text);return file
    def install(self,text):print(run(runtime,'--office-policy-install',self.written(text)).strip())
    def remove(self):(runtime.parent/'office.json').unlink(missing_ok=True)
    def tool(self,text):
        result=subprocess.run([str(runtime),'--office-check',str(self.written(text))],capture_output=True,text=True,errors='replace',timeout=60)
        return result.stdout+result.stderr
    def reaches(self):return external() or external('8.8.8.8')
    def udp(self):return udp_dns()
    def fragments(self):
        answer=subprocess.run(['ping.exe','-n','2','-w','1500','-l','4000',self.router],capture_output=True,text=True,errors='replace',timeout=20)
        return answer.returncode==0 and answer.stdout.count('TTL=')==2
    def opened(self):return self.pipe.request('diagnostics')['officeFilterCount']
    @contextlib.contextmanager
    def vpn(self,everything):
        # An address of its own, new for every session: at the end of one the
        # network script removes every route to it, that of Windows as well.
        import mock_anyconnect
        address='198.51.100.10'
        powershell("New-NetIPAddress -InterfaceIndex 1 -IPAddress "+address+" -PrefixLength 32 -PolicyStore ActiveStore | Out-Null;"
            "while((Get-NetIPAddress -IPAddress "+address+").AddressState -ne 'Preferred'){Start-Sleep -Milliseconds 50};"
            # Every VPN server gets a route through the router of the network.
            # This one is on this computer, and its own way has to stay the best.
            "Set-NetIPInterface -InterfaceIndex 1 -AddressFamily IPv4 -InterfaceMetric 1;"
            "Set-NetRoute -InterfaceIndex 1 -DestinationPrefix "+address+"/32 -RouteMetric 0")
        try:
            server=mock_anyconnect.MockAnyConnect(root/'build/windows-office-fixture',runtime,address,everything=everything)
            server.ways=[]
            try:
                with self.ways_of(server):
                    mock_anyconnect.sign_in(self.pipe,server)
                    yield server
                    mock_anyconnect.sign_out(self.pipe)
            except BaseException:
                print('VPN server:',json.dumps(server.diagnostics()),server.ways);raise
            finally:server.close()
        finally:powershell("Remove-NetIPAddress -IPAddress "+address+" -Confirm:$false")
    @contextlib.contextmanager
    def ways_of(self,server):
        """Writes down the routers through which the VPN server is to be reached."""
        over=threading.Event()
        def look():
            while not over.wait(.1):
                table=subprocess.run(['route.exe','print','-4',server.host],capture_output=True,text=True,errors='replace',timeout=10).stdout
                for router in re.findall(r'^ *'+re.escape(server.host)+r' +255\.255\.255\.255 +(\d+\.\d+\.\d+\.\d+) ',table,re.M):
                    if router not in server.ways:server.ways.append(router)
        looker=threading.Thread(target=look);looker.start()
        try:yield
        finally:over.set();looker.join()
    def through_vpn(self,seconds):
        import mock_anyconnect
        return mock_anyconnect.through_vpn(seconds)
    @contextlib.contextmanager
    def phone(self):
        # Any other adapter that is up (the runner has one for its containers)
        # gets a router: from then on it is a second way out.
        name,index,address=powershell(
            "$a=Get-NetIPAddress -AddressFamily IPv4 | Where-Object {$_.InterfaceIndex -ne "+self.index+" -and $_.IPAddress -notlike '127.*' -and $_.IPAddress -notlike '169.254.*'} | Select-Object -First 1;"
            "\"$($a.InterfaceAlias)|$($a.InterfaceIndex)|$($a.IPAddress)\"").strip().split('|')
        other=address.rsplit('.',1)[0]+('.253' if not address.endswith('.253') else '.252')
        route="-InterfaceIndex "+index+" -DestinationPrefix 0.0.0.0/0 -NextHop "+other
        powershell("New-NetRoute "+route+" -RouteMetric 9000 -PolicyStore ActiveStore | Out-Null")
        try:yield name
        finally:powershell("Remove-NetRoute "+route+" -Confirm:$false")
    @contextlib.contextmanager
    def elsewhere(self):
        # The same router under another address, and nobody hears the servers
        # of the "office"; the rest of the internet can be reached.
        other=self.address.rsplit('.',1)[0]+('.253' if not self.address.endswith('.253') else '.252')
        new="New-NetRoute -InterfaceIndex "+self.index+" -DestinationPrefix 0.0.0.0/0 -PolicyStore ActiveStore -NextHop "
        old="Remove-NetRoute -InterfaceIndex "+self.index+" -DestinationPrefix 0.0.0.0/0 -Confirm:$false -NextHop "
        neighbour="-InterfaceIndex "+self.index+" -IPAddress "+other
        powershell("New-NetFirewallRule -Name '"+silence+"' -DisplayName 'CI: silent check servers' -Direction Outbound -Action Block -Protocol TCP -RemoteAddress 1.1.1.1,1.0.0.1 | Out-Null;"
            "$mac=(Get-NetNeighbor -InterfaceIndex "+self.index+" -IPAddress "+self.router+").LinkLayerAddress;"
            "Remove-NetNeighbor "+neighbour+" -Confirm:$false -ErrorAction SilentlyContinue;"
            "New-NetNeighbor "+neighbour+" -LinkLayerAddress $mac -State Permanent -PolicyStore ActiveStore | Out-Null;"
            +old+self.router+";"+new+other+" | Out-Null")
        try:yield other
        finally:
            powershell(old+other+";"+new+self.router+" | Out-Null;Remove-NetNeighbor "+neighbour+" -Confirm:$false;Remove-NetFirewallRule -Name '"+silence+"'")

report={'platform':sys.getwindowsversion().build,'version':version,
        'commit':os.environ['GITHUB_SHA'],
        'ci_run':'https://github.com/'+os.environ['GITHUB_REPOSITORY']+'/actions/runs/'+os.environ['GITHUB_RUN_ID']}
marker=root/'dist/windows-watchdog-finished'
marker.unlink(missing_ok=True)
watchdog=None;pipe=None;existing=None;fixture=None;gui=None
foreign='OpenConnect-CI-Unrelated-Policy-78196d3a'
silence='OpenConnect-CI-Silent-Check-Servers-78196d3a'
try:
    run(installer,'/S',timeout=90)
    run(runtime,'--service-ready') # Production client verifies SCM identity, not just a pipe name.
    pipe=Pipe();state=pipe.settled(False)
    assert state['service']['version']==report['version']
    report['control_pipe_access']=assert_control_pipe_is_closed_to_others(state)
    assert as_system(runtime,'--service-ready')==0,'The service does not answer the system account, so no management system can install or update'
    report['service_answers_the_system_account']='yes'
    # Every person at the computer controls the service, until an administrator
    # goes back to one account; an update keeps that.
    session=wintypes.DWORD();assert kernel.ProcessIdToSessionId(os.getpid(),ctypes.byref(session))
    admitted=as_another_person(runtime,'--service-ready')==0
    # In the session of the services nobody is a person at the computer.
    assert admitted==(session.value!=0),'Another person in session '+str(session.value)+': '+('admitted' if admitted else 'refused')
    pipe.close();pipe=None
    print(run(runtime,'--service-users','installer').strip());run(runtime,'--service-ready')
    assert as_another_person(runtime,'--service-ready')!=0,'Another person controls a service that belongs to one account'
    run(installer,'/S',timeout=150);run(runtime,'--service-ready')
    assert 'Only the account' in run(runtime,'--service-users'),'An update forgot who controls the service'
    pipe=Pipe();assert_control_pipe_is_closed_to_others(pipe.settled(False),everyone_here=False);pipe.close();pipe=None
    print(run(runtime,'--service-users','everyone').strip());run(runtime,'--service-ready')
    pipe=Pipe();assert_control_pipe_is_closed_to_others(pipe.settled(False))
    report['another_person_at_the_computer']='controls the service' if admitted else 'not tried: no session of a person'
    report['one_account_by_the_administrator']='kept by an update'
    report['installation_and_authenticated_status']='passed'
    assert not installed(),'The normal installer installed the settings of a company: '+', '.join(installed())
    report['normal_installer_carries_no_settings_of_a_company']='passed'
    pipe.request('firewall',{'enabled':'yes'},error=True)
    pipe.request('connect',{'gateway':'https://vpn.example.net','script':'untrusted.cmd'},error=True)
    # Per-server OpenConnect settings are checked against a fixed table.
    pipe.request('connect',{'gateway':'https://vpn.example.net','options':{'script':'untrusted.cmd'}},error=True)
    pipe.request('connect',{'gateway':'https://vpn.example.net','options':{'mtu':'1300'}},error=True)
    pipe.request('connect',{'gateway':'https://vpn.example.net','options':{'useragent':'x" & calc'}},error=True)
    report['invalid_ipc_requests']='rejected'
    # Opened by a person, the interface shows its window; started by the login
    # item, it is an icon next to the clock until a person opens it.
    assert native(login_item())=='"'+native(runtime)+'" --autostart',str(login_item())
    assert desktop_shortcut.is_file(),'No shortcut on the desktop'
    gui=start_interface()
    assert window_opens(gui),'Opened by a person, the interface showed no window'
    time.sleep(3);assert gui.poll() is None,'Installed GUI exited at startup'
    assert window_opens(gui,1),'The window did not stay open'
    # Closed with its button it leaves the icon; opened again, it comes back.
    for pid,window,_ in open_windows():user32.PostMessageW(window,0x0010,0,0) # WM_CLOSE
    time.sleep(2);assert gui.poll() is None and not open_windows(),'Closing the window did not leave the icon alone: '+str(open_windows())
    run(runtime);assert window_opens(gui),'A second start did not bring the closed window back'
    gui.terminate();gui.wait(10);gui=None
    gui=start_interface('--autostart')
    time.sleep(3);assert gui.poll() is None and not open_windows(),'The login item opened a window: '+str(open_windows())
    run(runtime,'--autostart');time.sleep(2)
    assert not open_windows(),'A second login item opened a window'
    run(runtime);assert window_opens(gui),'A start by a person did not open the window of the running interface'
    gui.terminate();gui.wait(10);gui=None
    report['packaged_gui_startup']='window when opened by a person; icon only at sign-in; a second start opens the window'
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
    # The exceptions for an office, with the guard in a program of the test.
    pipe.close();pipe=None
    import windows_office_guard
    office=windows_office_guard.Scenario(root,runtime,data,run,external,udp_dns,report)
    try:office.run_all()
    finally:office.close()
    pipe=Pipe();pipe.settled(False)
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
    # This user wants the window at sign-in, too; a silent update still leaves
    # it closed.
    only_icon_at_sign_in(False)
    gui=start_interface('--autostart')
    assert window_opens(gui),'The login item opened no window although the setting asks for one'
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
    # again, after a silent update without a window; close whatever it opened
    # before the next steps.
    time.sleep(3);assert not open_windows(),'A silent update opened a window: '+str(open_windows())
    reopened=subprocess.run([str(closer),str(runtime)],capture_output=True,text=True,errors='replace',timeout=60)
    assert reopened.returncode in (0,10,11),str(reopened.returncode)+' '+reopened.stdout
    report['interface_reopened_after_upgrade']='yes, as the icon alone' if reopened.returncode else 'no (see windows-installer.log)'
    only_icon_at_sign_in(None)
    assert pipe.settled(True) and not external()
    # Execute the actual installer again with ON, retaining blocking and intent.
    # What somebody switched off or deleted since does not come back with it.
    assert login_item() and desktop_shortcut.is_file(),'The update lost the login item or the desktop shortcut'
    switch_login_item_off();desktop_shortcut.unlink()
    pipe.close();pipe=None
    run(installer,'/S',timeout=90)
    pipe=Pipe();pipe.settled(True);assert not external()
    report['installer_upgrade_preserves_on']='passed'
    assert login_item() is None and not desktop_shortcut.exists(),'The update brought back what was switched off'
    report['update_keeps_login_item_and_desktop_shortcut_choices']='passed'
    pipe.close();pipe=None
    update_over_files_in_use(installer,runtime,run)
    report['update_waits_for_files_in_use']='passed'
    pipe=Pipe();pipe.settled(True);assert not external()
    # A first installation that stopped half-way and is run again is not an
    # update: nobody has switched anything off yet.
    forget_registration()
    pipe.close();pipe=None
    run(installer,'/S',timeout=90)
    pipe=Pipe();pipe.settled(True);assert not external()
    assert login_item() and desktop_shortcut.is_file(),'A repeated first installation left out the login item or the shortcut'
    report['repeated_first_installation_is_complete']='passed'
    pipe.close();pipe=None
    run(runtime,'--recover-killswitch',timeout=45)
    run(runtime,'--service-ready')
    pipe=Pipe();pipe.settled(False);assert external()
    report['administrator_recovery']='passed; service restarted with OFF saved'
    pipe.request('firewall',{'enabled':True,'gateway':''});pipe.settled(True)
    assert not external()
    pipe.request('firewall',{'enabled':False});pipe.settled(False)
    assert external();report['explicit_off_restores_network']='passed'
    pipe.close();pipe=None
    from office_scenario import Scenario
    host=OfficeHost()
    try:Scenario(host,report).run()
    finally:host.close()
    pipe=Pipe();pipe.settled(False)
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
    # office.json next to the normal installer: the program itself puts it in
    # place and the service believes it. A refused one is a line in the log and
    # no failed installation, and an update without one leaves the old one alone.
    def with_files(source,files):
        """The installer in a directory of its own, with these files next to it."""
        beside=root/'build/installer-check'
        shutil.rmtree(beside,ignore_errors=True);beside.mkdir(parents=True)
        shutil.copy2(source,beside/source.name)
        for name,contents in files.items():(beside/name).write_bytes(contents)
        return beside/source.name
    def office(number):return b'{"schema":1,"version":%d,"servers":["192.0.2.5:8443"],"keys":["%s"]}'%(number,b'0'*64)
    run(with_files(installer,{'office.json':b'{"schema":1}'}),'/S',timeout=150)
    run(runtime,'--service-ready')
    assert not installed() and 'office.json was not installed.' in (runtime.parent/'installer.log').read_text(errors='replace'),'A wrong office.json was not refused with a reason'
    for source in (with_files(installer,{'office.json':office(2)}),installer):
        run(source,'/S',timeout=150);run(runtime,'--service-ready')
        assert installed()=={'office.json':office(2)},'office.json next to the installer was not installed, or an update lost it'
        pipe=Pipe();known=pipe.request('status').get('office',{});pipe.close();pipe=None
        assert known.get('policyVersion')==2 and not known.get('policyError'),'The service does not use the installed office.json: '+json.dumps(known)
    uninstall()
    report['office_policy_next_to_the_installer']='installed and read by the service; kept by an update; a wrong one refused; removed with the program'
    # An installer built with a preset installs what it carries: a list of
    # servers, an office.json or both. A file next to the installer wins.
    other={'default-servers.json':b'{"servers":[{"name":"Beside","gateway":"vpn.example.net"}]}','office.json':office(1000000000)}
    for preset_installer in preset_installers:
        preset=preset_installer.stem.rsplit('-v'+version+'-',1)[1]
        carried={name:(root/'presets'/preset/name).read_bytes() for name in company if (root/'presets'/preset/name).exists()}
        run(preset_installer,'/S',timeout=150)
        run(runtime,'--service-ready')
        assert carried and installed()==carried,'The preset installer did not install what it carries'
        if 'office.json' not in carried:
            # There is room for one. It is written into the finished installer,
            # as an administrator does it, and then nothing lies next to that.
            source,filled=root/'build/office-for-the-room.json',root/'build'/preset_installer.name
            source.write_bytes(office(5)+b'\n')
            print(run(sys.executable,root/'scripts/preset-builds.py','fill-office',preset_installer,source,filled).strip())
            run(with_files(filled,{}),'/S',timeout=150);run(runtime,'--service-ready')
            assert installed()=={**carried,'office.json':office(5)+b'\n'},'The office.json written into the installer was not installed: '+(runtime.parent/'installer.log').read_text(errors='replace')[-1500:]
            pipe=Pipe();known=pipe.request('status').get('office',{});pipe.close();pipe=None
            assert known.get('policyVersion')==5 and not known.get('policyError'),'The service does not use it: '+json.dumps(known)
            report['office_policy_written_into_a_finished_installer']='passed'
        run(with_files(preset_installer,other),'/S',timeout=150)
        assert installed()==other,'The files next to the installer did not win over the carried ones'
        uninstall()
        assert external(),'Removing the preset installation did not leave network available'
        report.setdefault('preset_installers',{})[preset]='carried files installed; files next to the installer win'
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
        "Remove-NetFirewallRule -Name '"+foreign+"','"+silence+"' -ErrorAction SilentlyContinue"],capture_output=True,timeout=15)
    (root/'dist/windows-verification.json').write_text(json.dumps(report,indent=2)+'\n')
print(json.dumps(report,indent=2))
