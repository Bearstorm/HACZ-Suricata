import os
import subprocess
import time
from pathlib import Path

def main():
    while True:
        try:
            subprocess.run(["python3", "/mqtt-status.py"], check=False)
        except OSError:
            pass
        print("HACZE SCUTELIS MQTT unavailable or disconnected; diagnostics continue", flush=True)
        time.sleep(120)

if __name__ == "__main__":
    main()
