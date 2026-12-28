#!/usr/bin/env python3
"""Local TLS/CSTP fixture for actual VPN sessions with Wintun and utun, without a VPN account.

The generated CA is added ONLY to a disposable runner's installed copy. Never
to the staged artifact, source tree, or operating system's certificate store.
This fixture is deliberately not a production VPN server.
"""
import contextlib
import json
import pathlib
import shutil
import socket
import socketserver
import ssl
import struct
import subprocess
import threading
import time
import urllib.parse


def checksum(data):
    if len(data)%2:data+=b'\0'
    total=sum(struct.unpack('!%dH'%(len(data)//2),data))
    while total>>16:total=(total&65535)+(total>>16)
    return (~total)&65535


def udp_reply(packet):
    if len(packet)<28 or packet[0]>>4!=4 or packet[9]!=17:return None
    ihl=(packet[0]&15)*4
    if ihl<20 or len(packet)<ihl+8:return None
    source,destination,length,_=struct.unpack_from('!HHHH',packet,ihl)
    if destination!=12345 or length<8 or ihl+length>len(packet):return None
    payload=packet[ihl+8:ihl+length]
    udp=struct.pack('!HHHH',destination,source,length,0)+payload
    ip=struct.pack('!BBHHHBBH4s4s',0x45,0,20+len(udp),1,0,64,17,0,packet[16:20],packet[12:16])
    ip=ip[:10]+struct.pack('!H',checksum(ip))+ip[12:]
    return ip+udp


# --- what a test does with a session; "channel" is its connection to the service
def sign_in(channel,server,**profile):
    channel.events.clear()
    channel.request('connect',{'gateway':server.url,'protocol':'anyconnect','legacyAuth':True,'disableUdp':True,**profile})
    deadline,said=time.monotonic()+45,[]
    while True:
        state=channel.request('status')
        events,channel.events=channel.events,[]
        for event in events:
            if event.get('event')=='auth':
                channel.request('auth',{'challenge':event['challenge'],'accepted':True,'answer':'fixture-only' if event.get('secret') else 'ci-user'})
            said.append(event.get('message') or event.get('phase') or event.get('event'))
            assert event.get('event')!='error',said[-30:]
        if state['vpn']['state']=='connected':break
        assert time.monotonic()<deadline,'The VPN did not connect: '+json.dumps(state)
        time.sleep(.1)
    assert through_vpn(),'Nothing comes back through the VPN'


def sign_out(channel):
    channel.request('disconnect')
    deadline=time.monotonic()+20
    while channel.request('status')['vpn']['state']!='disconnected':
        assert time.monotonic()<deadline,'The VPN session did not end';time.sleep(.1)


def through_vpn(seconds=10):
    """Does an answer come back from the other side?"""
    question,deadline=b'Is anybody there?',time.monotonic()+seconds
    while time.monotonic()<deadline:
        with contextlib.suppress(OSError):
            with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as probe:
                probe.settimeout(1);probe.sendto(question,('192.0.2.1',12345))
                if probe.recv(512)==question:return True
        time.sleep(.1)
    return False


class MockAnyConnect:
    def __init__(self, directory, runtime, host=None, dns='', everything=False, write=pathlib.Path.write_bytes):
        """host: an address of this computer, otherwise the one it goes online with;
        dns: the name servers of the VPN; everything: all traffic goes through the VPN;
        write(path, data): for a list of authorities that needs more rights."""
        self.directory=pathlib.Path(directory);self.directory.mkdir(parents=True,exist_ok=True)
        self.ca=pathlib.Path(runtime).parent/'ca-bundle.crt'
        self.original=self.ca.read_bytes();self.write=write
        # A local NIC address is a valid selected gateway; no public listener is opened.
        with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as probe:
            probe.connect(('192.0.2.1',9));self.host=host or probe.getsockname()[0]
        self.offer=b'X-CSTP-Address: 192.0.2.2\r\nX-CSTP-Netmask: 255.255.255.0\r\n'
        if dns:self.offer+=b''.join(b'X-CSTP-DNS: '+address.encode()+b'\r\n' for address in dns.split())
        if not everything:self.offer+=b'X-CSTP-Split-Include: 192.0.2.0/255.255.255.0\r\n'
        cert=self.directory/'fixture-cert.pem';key=self.directory/'fixture-key.pem'
        # With a configuration of its own: what the one of the system adds by
        # itself would be there twice, and GnuTLS refuses the whole list then.
        config=self.directory/'fixture.cnf'
        config.write_text('[req]\ndistinguished_name=name\nx509_extensions=own\nprompt=no\n[name]\nCN=OpenConnect disposable CI fixture\n'
            '[own]\nbasicConstraints=critical,CA:TRUE\nsubjectAltName=IP:'+self.host+'\n')
        subprocess.run([shutil.which('openssl'),'req','-x509','-newkey','rsa:2048','-sha256','-nodes','-days','1','-config',str(config),
            '-keyout',str(key),'-out',str(cert)],check=True,capture_output=True,timeout=20)
        self.write(self.ca,self.original+b'\n'+cert.read_bytes())
        context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);context.load_cert_chain(cert,key)
        fixture=self
        class Server(socketserver.ThreadingTCPServer):
            allow_reuse_address=True;daemon_threads=True
            def get_request(self):
                sock,peer=super().get_request()
                try:return context.wrap_socket(sock,server_side=True),peer
                except OSError as error:
                    # Swallowed by socketserver: a refused certificate, for one.
                    fixture.errors.append(type(error).__name__+': '+str(getattr(error,'reason','')));raise
            def handle_error(self,request,address):
                # Record only the exception class; no bodies or credentials.
                import sys
                fixture.errors.append(sys.exc_info()[0].__name__)
        class Handler(socketserver.BaseRequestHandler):
            def handle(self):
                self.request.settimeout(35);stream=self.request.makefile('rb')
                while True:
                    line=stream.readline(8192)
                    if not line:return
                    method,path,_=line.decode('ascii').strip().split(' ',2)
                    headers={}
                    for _ in range(100):
                        line=stream.readline(8192)
                        if line in (b'\r\n',b'\n'):break
                        name,value=line.decode('latin1').split(':',1);headers[name.lower()]=value.strip()
                    size=int(headers.get('content-length','0'))
                    if size>65536:return
                    body=stream.read(size)
                    if method=='CONNECT':
                        assert 'ci-session' in headers.get('cookie','')
                        self.request.sendall(b'HTTP/1.1 200 CONNECTED\r\nX-CSTP-Version: 1\r\nX-CSTP-MTU: 1406\r\n'
                            +fixture.offer+b'X-CSTP-Keepalive: 10\r\n\r\n')
                        fixture.sessions+=1;fixture.session=self.request;fixture.cstp.set()
                        while True:
                            header=stream.read(8)
                            if len(header)!=8 or header[:4]!=b'STF\x01':return
                            length,kind,_=struct.unpack('!HBB',header[4:]);payload=stream.read(length)
                            if len(payload)!=length:return
                            if kind==3:self.request.sendall(b'STF\x01\x00\x00\x04\x00')
                            elif kind==0:
                                fixture.received_packets+=1
                                reply=udp_reply(payload)
                                if reply:
                                    self.request.sendall(b'STF\x01'+struct.pack('!HBB',len(reply),0,0)+reply)
                                    fixture.sent_replies+=1
                                    fixture.data.set()
                            elif kind in (5,9):return
                    elif method=='POST':
                        values=urllib.parse.parse_qs(body.decode('ascii'))
                        assert values.get('username')==['ci-user'] and values.get('password')==['fixture-only']
                        fixture.authenticated.set()
                        self.reply(b'<auth id="success"/>',b'Set-Cookie: webvpn=ci-session; Secure; HttpOnly\r\n')
                    else:
                        self.reply(b'<auth id="main"><message>Disposable CI VPN</message><form method="post" action="/">'
                            b'<input type="text" name="username" label="Username:"/>'
                            b'<input type="password" name="password" label="Password:"/></form></auth>')
            def reply(self, body, extra=b''):
                self.request.sendall(b'HTTP/1.1 200 OK\r\nContent-Type: text/xml\r\nConnection: keep-alive\r\n'+extra+
                    b'Content-Length: '+str(len(body)).encode()+b'\r\n\r\n'+body)
        self.authenticated=threading.Event();self.cstp=threading.Event();self.data=threading.Event()
        self.received_packets=0;self.sent_replies=0;self.sessions=0;self.session=None;self.errors=[]
        self.server=Server((self.host,0),Handler)
        self.url='https://'+self.host+':'+str(self.server.server_address[1])
        threading.Thread(target=self.server.serve_forever,daemon=True).start()
    def drop(self):
        """The connection breaks; the program is expected to make a new one by itself."""
        self.session.shutdown(socket.SHUT_RDWR)
    def diagnostics(self):
        return {'authenticated':self.authenticated.is_set(),'cstp':self.cstp.is_set(),'sessions':self.sessions,
                'received_packets':self.received_packets,'sent_replies':self.sent_replies,
                'errors':self.errors[-8:]}
    def close(self):
        self.server.shutdown();self.server.server_close();self.write(self.ca,self.original)
        shutil.rmtree(self.directory)
