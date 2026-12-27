"""Loopback HTTP integration test with simulated trusted ingress, no live engine."""
import http.client
import runpy
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest.mock import Mock
HERE=Path(__file__).parent
handle=runpy.run_path(str(HERE/"ips-http-adapter.py"))["handle"]
Control=runpy.run_path(str(HERE/"ips-control.py"))["Control"]

class HTTPTests(unittest.TestCase):
    def setUp(self):
        controller=Mock()
        controller.status.return_value={"state":"running","exit_code":None}
        controller.recovery_required.return_value=False
        self.controller=controller
        control=Control(controller,enabled=True)
        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                if self.path!="/ips/action":
                    self.send_error(404)
                    return
                try:
                    lengths=self.headers.get_all("Content-Length",[])
                    if len(lengths)!=1 or self.headers.get("Transfer-Encoding"):
                        raise ValueError()
                    size=int(lengths[0])
                    if not 0<size<=1024:
                        raise ValueError()
                    body=self.rfile.read(size)
                    if len(body)!=size:
                        raise ValueError()
                    # Explicit test-only simulation of the trusted proxy peer.
                    code=handle(control,method="POST",peer="172.30.32.2",headers=self.headers,body=body,expected_csrf="test-token",trusted_supervisor=True)
                except (ValueError,OSError):
                    code=400
                self.send_response(code)
                self.send_header("Content-Length","0")
                self.end_headers()
            def do_GET(self):
                self.send_error(405)
            def log_message(self,*args): pass
            def setup(self):
                super().setup()
                self.connection.settimeout(3)
        self.server=HTTPServer(("127.0.0.1",0),Handler)
        self.thread=threading.Thread(target=self.server.serve_forever,daemon=True)
        self.thread.start()
        self.addCleanup(self.close_server)
    def close_server(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=3)
    def request(self,method="POST",path="/ips/action",body="action=stop&confirm=stop&csrf=test-token",group="system-admin"):
        conn=http.client.HTTPConnection("127.0.0.1",self.server.server_port,timeout=5)
        try:
            conn.request(method,path,body=body,headers={"Content-Type":"application/x-www-form-urlencoded","X-Remote-User-Id":"a"*32,"X-Remote-User-Groups":group})
            response=conn.getresponse()
            response.read()
            return response.status
        finally:
            conn.close()
    def test_authorized_stop(self):
        self.assertEqual(self.request(),204)
        self.controller.stop.assert_called_once_with()
    def test_denials(self):
        self.assertEqual(self.request(group="system-users"),403)
        self.assertEqual(self.request(body="action=stop&confirm=stop&csrf=wrong"),403)
        self.assertEqual(self.request(body="action=stop&confirm=start&csrf=test-token"),400)
        self.assertEqual(self.request(method="GET"),405)
        self.assertEqual(self.request(path="/other"),404)
        self.assertEqual(self.request(body="x"*1025),400)
        self.controller.stop.assert_not_called()
if __name__=="__main__": unittest.main()
