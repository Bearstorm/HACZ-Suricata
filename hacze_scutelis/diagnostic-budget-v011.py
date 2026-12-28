import runpy,sys,resource,os
from pathlib import Path
def budget(status, limit=1024**3, reserve=5*1024**3):
    return max(0,min((limit-status["log_bytes"])//32,(status["free_bytes"]-reserve)//32,16*1024**2))
if __name__=="__main__":
    guard=runpy.run_path(str(Path(__file__).with_name("storage-guard-v011.py")))
    status=guard["storage_status"]("/data")
    n=budget(status,limit=status["log_limit_bytes"])
    if n<4096:
        sys.exit("HACZE SCUTELIS diagnostic log budget exhausted")
    resource.setrlimit(resource.RLIMIT_FSIZE,(n,n))
    os.execvp(sys.argv[1],sys.argv[1:])
