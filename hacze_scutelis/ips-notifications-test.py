import datetime
import http.client
import json
from pathlib import Path
import runpy
import socket
import tempfile
import time
import unittest
from unittest.mock import Mock

HERE=Path(__file__).parent
n=runpy.run_path(str(HERE/"ips-notifications.py"))
Dispatcher=n["Dispatcher"]

class Notifications(unittest.TestCase):
    def test_explicit_config(self):
        for config in ({},{"mode":"ids","ips_notifications":True},{"mode":"ips","ips_notifications":"true"},
                       {"mode":"ips","ips_notifications":True,"ips_notify_hourly_limit":0}):
            self.assertIsNone(n["limits"](config))
        self.assertEqual(n["limits"]({"mode":"ips","ips_notifications":True}),(900,6))

    def test_limits_across_restart_and_failure(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/"budget"
            state={"engine":"failure","storage":"pressure","incident":"timestamp"}
            send=Mock(return_value=True)
            dispatch=Dispatcher(path,(900,2))
            dispatch.poll(state,100,send)
            Dispatcher(path,(900,2)).poll(state,120,send)
            dispatch=Dispatcher(path,(900,2))
            dispatch.poll(state,1600,send)
            self.assertEqual([x.args[0] for x in send.call_args_list],["engine","storage"])
            send.return_value=False
            dispatch.poll(state,3800,send)
            Dispatcher(path,(900,2)).poll(state,3900,send)
            self.assertEqual(send.call_count,3)
            send.side_effect=TimeoutError()
            with self.assertRaises(TimeoutError):
                dispatch.poll(state,4800,send)
            Dispatcher(path,(900,2)).poll(state,4810,send)
            self.assertEqual(send.call_count,4)

    def test_four_conditions_from_local_history(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            directory=root/"ips-history"
            directory.mkdir()
            now=datetime.datetime.now(datetime.timezone.utc)
            store=runpy.run_path(str(HERE/"ips-history-store.py"))
            store["ingest"](directory/"history.sqlite",[dict(timestamp=now.isoformat(),severity=1,verdict="detected")])
            (directory/"health.json").write_text(json.dumps(dict(paused=True,time=time.time())))
            status=dict(process={"state":"running"},storage_pressure=False,recovery_required=False)
            check=n["conditions"]
            self.assertEqual(set(check(root,status,time.time(),False)),{"incident","history","storage"})
            status.update(process={"state":"exited"},recovery_required=True)
            self.assertEqual(check(root,status,time.time(),True),{"engine":"failure"})
            status.update(recovery_required=False)
            self.assertEqual(check(root,status,time.time(),True),{})

    def test_in_memory_http(self):
        for code in (200,401,503):
            client,server=socket.socketpair()
            with client,server:
                server.sendall(f"HTTP/1.1 {code} Test\r\nContent-Length: 0\r\n\r\n".encode())
                def factory(host,timeout):
                    self.assertEqual(timeout,4)
                    connection=http.client.HTTPConnection(host,timeout=timeout)
                    connection.sock=client
                    return connection
                self.assertEqual(n["post"](factory,"test-token","engine"),code==200)
                request=server.recv(8192)
                self.assertIn(b"POST /core/api/services/persistent_notification/create ",request)
                self.assertIn(b"Authorization: Bearer test-token",request)
                self.assertIn(b"hacze_scutelis_ips_engine",request)

if __name__=="__main__":
    unittest.main()
