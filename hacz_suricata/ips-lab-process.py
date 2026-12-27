import runpy
import subprocess
import sys
import time
from pathlib import Path

# Only used inside the disposable CI container and its test namespaces.
directory=Path(sys.argv[1])
controller=runpy.run_path(str(Path(__file__).with_name("ips-process.py")))["ProcessController"]
def run(*args, **kwargs):
    return subprocess.run(args,check=True,timeout=30,**kwargs)
prefix=["ip","netns","exec","haczips"]
config=str(directory/"config.yaml")
run(*prefix,"suricata","-T","-c",config,"-S",str(directory/"test.rules"),"-l",str(directory))
with (directory/"process.log").open("w") as log:
    owner_class=runpy.run_path(str(Path(__file__).with_name("ips-owner.py")))["Ownership"]
    lock_path=directory/"engine-test.lock"
    owner=owner_class(lock_path)
    owner.acquire()
    def spawn(argv, **kwargs):
        return subprocess.Popen(argv,stdout=log,stderr=subprocess.STDOUT,pass_fds=(owner.fd,),**kwargs)
    process=controller(spawn)
    try:
        process.start(prefix+["suricata","--af-packet","-c",config,"-l",str(directory)],validated=True)
        time.sleep(8)
        assert process.status()["state"]=="running"
        # Closing the parent's descriptor models loss of its lock reference.
        owner.release()
        contender=owner_class(lock_path)
        try:
            contender.acquire()
        except BlockingIOError:
            print("Engine retained inherited ownership lock",flush=True)
        else:
            contender.release()
            raise AssertionError("Engine did not retain inherited ownership lock")
        run("ip","netns","exec","haczleft","arping","-c","2","-w","4","-I","left0","198.18.0.2")
        blocked=subprocess.run(["ip","netns","exec","haczleft","ping","-c","2","-W","1","198.18.0.2"],timeout=10)
        assert blocked.returncode==1,"Expected ICMP packet loss"
        server=["ip","netns","exec","haczright",sys.executable,"-c",'import socket; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.bind(("198.18.0.2",19001)); s.settimeout(8); data,addr=s.recvfrom(1024); assert data==b"HACZ benign"; s.sendto(data,addr)']
        with subprocess.Popen(server) as receiver:
            time.sleep(1)
            run("ip","netns","exec","haczleft",sys.executable,"-c",'import socket; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.settimeout(5); s.sendto(b"HACZ benign",("198.18.0.2",19001)); assert s.recvfrom(1024)[0]==b"HACZ benign"')
            assert receiver.wait(timeout=10)==0
        (directory/"source.rules").write_bytes((directory/"test.rules").read_bytes())
        run(*prefix,sys.executable,"hacz_suricata/ips-emergency.py",str(directory/"source.rules"),config,str(directory/"test.rules"),str(directory/"command.sock"))
        assert process.status()["state"]=="running"
        run("ip","netns","exec","haczleft","ping","-c","2","-W","2","198.18.0.2")
        time.sleep(3)
    finally:
        try:
            result=process.stop(timeout=15)
        finally:
            owner.release()
    assert result=={"state":"exited","exit_code":0},result
    with owner_class(lock_path):
        print("Engine ownership released after shutdown",flush=True)
    print("IPS controller clean shutdown verified")
