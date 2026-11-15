#!/usr/bin/env python3
"""Local isolated K3s lab only. Replay real CRI wire bytes into held UNIX queues.
The replay is a controlled retention fixture, not natural recovery-rate evidence.
"""
import json, os, socket, struct, sys, time
ROOT='/scenario'
PREFACE=b'PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n'
def varint(n):
    out=bytearray()
    while n>=128:out.append((n&127)|128);n>>=7
    out.append(n);return bytes(out)
def field(tag,value):
    if isinstance(value,str):value=value.encode()
    return varint(tag*8+2)+varint(len(value))+value
def frame(ty,flags,stream,data=b''):
    return len(data).to_bytes(3,'big')+bytes([ty,flags])+stream.to_bytes(4,'big')+data
def literal(name,value):return b'\0'+varint(len(name))+name+varint(len(value))+value
def request(method,body):
    h=b'\x83\x86'+literal(b':path',('/runtime.v1.RuntimeService/'+method).encode())+literal(b':authority',b'localhost')+literal(b'content-type',b'application/grpc')+literal(b'te',b'trailers')
    return PREFACE+frame(4,0,0)+frame(1,4,1,h)+frame(0,1,1,b'\0'+len(body).to_bytes(4,'big')+body)
def exact(s,n):
    b=bytearray()
    while len(b)<n:
        r=s.recv(n-len(b))
        if not r:raise RuntimeError('closed before response')
        b.extend(r)
    return bytes(b)
def rpc(method,body):
    s=socket.socket(socket.AF_UNIX);s.settimeout(30);s.connect('/runtime/containerd.sock');q=request(method,body);s.sendall(q);reply=bytearray()
    while len(reply)<1<<20:
        h=exact(s,9);n=int.from_bytes(h[:3],'big');p=exact(s,n);reply.extend(h+p)
        if h[3]==4 and not h[4]&1:s.sendall(frame(4,1,0))
        if int.from_bytes(h[5:9],'big')==1 and h[3] in (0,1) and h[4]&1:break
    return s,q,bytes(reply)

def main():
    target=open(ROOT+'/target.txt').read().strip();held=[];oracle=[]
    path=ROOT+'/control.sock'
    if os.path.exists(path):os.unlink(path)
    listener=socket.socket(socket.AF_UNIX);listener.bind(path);listener.listen(16);held.append(listener)
    cases=[('Version',field(1,'0.1.0')),('Status',b''),('ExecSync',field(1,target)+field(2,'/bin/sh')+field(2,'-c')+field(2,'printf control-ok; exit 0')+b'\x18\x05'),('ExecSync',field(1,target)+field(2,'/bin/sh')+field(2,'-c')+field(2,'printf control-failed >&2; exit 7')+b'\x18\x05'),('Exec',field(1,target)+field(2,'/bin/true')+b'\x28\x01')]
    for index,(method,body) in enumerate(cases):
        live,q,p=rpc(method,body);held.append(live)
        client=socket.socket(socket.AF_UNIX)
        if index==1:client.bind(b'\0rrudrok\0abstract-\xff')
        client.connect(path);server,_=listener.accept();client.sendall(q);server.sendall(p);held.extend([client,server])
        oracle.append({'method':method,'client_fd':client.fileno(),'server_fd':server.fileno(),'live_fd':live.fileno(),'request_bytes':len(q),'response_bytes':len(p),'scenario':'controlled_replay_of_real_cri','expected_exit':0 if index==2 else 7 if index==3 else None})
        open(ROOT+f'/wire-{index}-request.bin','wb').write(q);open(ROOT+f'/wire-{index}-response.bin','wb').write(p)
    # Natural connection: request consumed by containerd, response deliberately unread.
    natural=socket.socket(socket.AF_UNIX);natural.connect('/runtime/containerd.sock');natural.sendall(request('Version',field(1,'0.1.0')));held.append(natural)
    child=os.fork()
    if child==0:
        # All inherited descriptors stay open; neither process is declared sender by the analyzer.
        while True:time.sleep(60)
    json.dump({'pid':os.getpid(),'shared_fd_child':child,'target':target,'cases':oracle,'natural_fd':natural.fileno(),'decoy':'/run/containerd/containerd.sock runtime.v1.RuntimeService/ExecSync'},open(ROOT+'/oracle.json','w'),indent=2)
    print('READY control queues',flush=True)
    while True:time.sleep(60)
if __name__=='__main__':main()
