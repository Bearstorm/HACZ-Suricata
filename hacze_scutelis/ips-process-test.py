import runpy
import tempfile
import subprocess
from unittest.mock import Mock
import sys
import unittest
from pathlib import Path
Controller=runpy.run_path(str(Path(__file__).with_name("ips-process.py")))["ProcessController"]

class ProcessTests(unittest.TestCase):
    def setUp(self):
        self.controller=Controller()
        self.addCleanup(self.controller.stop)
    def test_refusal(self):
        with self.assertRaises(ValueError):
            self.controller.start([sys.executable,"-c","pass"])
        self.assertEqual(self.controller.status()["state"],"stopped")
    def test_lifecycle(self):
        argv=[sys.executable,"-c","import time; time.sleep(60)"]
        self.assertEqual(self.controller.start(argv,validated=True)["state"],"running")
        with self.assertRaises(RuntimeError):
            self.controller.start(argv,validated=True)
        self.assertEqual(self.controller.stop()["state"],"exited")
        self.assertEqual(self.controller.stop()["state"],"exited")
        self.assertEqual(self.controller.start(argv,validated=True)["state"],"running")
    def test_spawn_failure(self):
        with self.assertRaises(OSError):
            self.controller.start(["/nonexistent-hacze-scutelis-test-binary"],validated=True)
        self.assertEqual(self.controller.status()["state"],"stopped")

    def test_timeout_escalation(self):
        child=Mock()
        child.poll.side_effect=[None,None,-9]
        child.wait.side_effect=[subprocess.TimeoutExpired("test",1),-9]
        controller=Controller(spawn=Mock(return_value=child))
        self.assertEqual(controller.start(["test"],validated=True)["state"],"running")
        self.assertEqual(controller.stop(timeout=1),{"state":"exited","exit_code":-9})
        child.terminate.assert_called_once_with()
        child.kill.assert_called_once_with()

    def test_immediate_exit(self):
        child=Mock()
        child.poll.return_value=7
        controller=Controller(spawn=Mock(return_value=child))
        self.assertEqual(controller.start(["test"],validated=True),{"state":"exited","exit_code":7})
        controller.stop()
        child.terminate.assert_not_called()
        child.kill.assert_not_called()

    def test_invalid_argv(self):
        for argv in (None, "test", [], [""], [42]):
            with self.subTest(argv=argv):
                with self.assertRaises(ValueError):
                    self.controller.start(argv,validated=True)
                self.assertEqual(self.controller.status()["state"],"stopped")

    def test_controller_ownership(self):
        with tempfile.TemporaryDirectory() as tmp:
            lock=Path(tmp)/"owner.lock"
            first=Controller(lock_path=lock)
            second=Controller(lock_path=lock)
            argv=[sys.executable,"-c","import time; time.sleep(60)"]
            try:
                first.start(argv,validated=True)
                with self.assertRaises(BlockingIOError):
                    second.start(argv,validated=True)
                first.stop()
                self.assertEqual(second.start(argv,validated=True)["state"],"running")
            finally:
                first.stop()
                second.stop()

    def test_lock_released_after_spawn_failure(self):
        with tempfile.TemporaryDirectory() as tmp:
            lock=Path(tmp)/"owner.lock"
            first=Controller(lock_path=lock)
            with self.assertRaises(OSError):
                first.start(["/nonexistent-hacze-scutelis-test-binary"],validated=True)
            second=Controller(lock_path=lock)
            self.assertTrue(second.recovery_required())
            self.assertTrue(second.acknowledge_recovery())
            try:
                second.start([sys.executable,"-c","import time; time.sleep(60)"],validated=True)
            finally:
                second.stop()

    def test_busy_owner_prevents_candidate_creation(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory=Path(tmp)
            lock=directory/"owner.lock"
            first=Controller(lock_path=lock)
            second=Controller(lock_path=lock)
            build=Mock()
            try:
                first.start([sys.executable,"-c","import time; time.sleep(60)"],validated=True)
                with self.assertRaises(BlockingIOError):
                    second.start_candidate(directory/"config.yaml",directory/"test.rules",directory,build_candidate=build)
                build.assert_not_called()
                self.assertFalse((directory/"config.yaml").exists())
            finally:
                first.stop()

    def test_candidate_validation_under_lock(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory=Path(tmp)
            config=directory/"config.yaml"
            rules=directory/"test.rules"
            config.write_text("default-rule-path: "+str(directory)+"\nrule-files: [test.rules]\n")
            rules.write_text("rules")
            lock=directory/"owner.lock"
            contender=Controller(lock_path=lock)
            spawn=Mock(return_value=Mock(poll=Mock(return_value=0)))
            controller=Controller(spawn=spawn,lock_path=lock)
            def runner(*args,**kwargs):
                with self.assertRaises(BlockingIOError):
                    contender.start(["test"],validated=True)
                self.assertEqual(args[0][0:2],["suricata","-T"])
                self.assertTrue(kwargs["check"])
                self.assertNotIn("-S",args[0])
            result=controller.start_candidate(config,rules,directory,runner=runner)
            self.assertEqual(result["state"],"exited")
            self.assertEqual(spawn.call_args.args[0],["suricata","--af-packet","-c",str(config),"-l",str(directory)])

    def test_candidate_validation_failure(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory=Path(tmp)
            config=directory/"config.yaml"
            rules=directory/"test.rules"
            config.write_text("default-rule-path: "+str(directory)+"\nrule-files: [test.rules]\n")
            rules.write_text("rules")
            lock=directory/"owner.lock"
            spawn=Mock()
            controller=Controller(spawn=spawn,lock_path=lock)
            runner=Mock(side_effect=subprocess.CalledProcessError(1,"suricata"))
            with self.assertRaises(subprocess.CalledProcessError):
                controller.start_candidate(config,rules,directory,runner=runner)
            spawn.assert_not_called()
            self.assertEqual(controller.status()["state"],"stopped")
            contender=Controller(lock_path=lock)
            try:
                contender.start([sys.executable,"-c","import time; time.sleep(60)"],validated=True)
            finally:
                contender.stop()

    def test_candidate_refuses_changed_config(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory=Path(tmp)
            config=directory/"config.yaml"
            rules=directory/"test.rules"
            config.write_text("default-rule-path: "+str(directory)+"\nrule-files: [test.rules]\n")
            rules.write_text("rules")
            spawn=Mock()
            controller=Controller(spawn=spawn,lock_path=directory/"owner.lock")
            def runner(*args,**kwargs):
                rules.write_text("changed")
            with self.assertRaises(RuntimeError):
                controller.start_candidate(config,rules,directory,runner=runner)
            spawn.assert_not_called()

    def test_candidate_refuses_unrelated_rules(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory=Path(tmp)
            config=directory/"config.yaml"
            rules=directory/"test.rules"
            rules.write_text("rules")
            config.write_text("default-rule-path: "+str(directory)+"\nrule-files: [other.rules]\n")
            spawn=Mock()
            runner=Mock()
            controller=Controller(spawn=spawn,lock_path=directory/"owner.lock")
            with self.assertRaises(ValueError):
                controller.start_candidate(config,rules,directory,runner=runner)
            spawn.assert_not_called()
            runner.assert_not_called()

    def test_candidate_requires_ownership(self):
        with self.assertRaises(RuntimeError):
            Controller().start_candidate("config","rules","directory")

    def test_unexpected_exit_latches_even_zero(self):
        for code in (0,7,-9):
            with self.subTest(code=code):
                child=Mock()
                child.poll.return_value=code
                spawn=Mock(return_value=child)
                controller=Controller(spawn=spawn)
                controller.start(["test"],validated=True)
                self.assertTrue(controller.recovery_required())
                controller.stop()
                with self.assertRaises(RuntimeError):
                    controller.start(["test"],validated=True)
                spawn.assert_called_once()
                self.assertTrue(controller.acknowledge_recovery())
                self.assertFalse(controller.recovery_required())
                self.assertFalse(controller.acknowledge_recovery())
                replacement=Mock(poll=Mock(return_value=None))
                spawn.return_value=replacement
                controller.start(["test"],validated=True)
                self.assertEqual(spawn.call_count,2)
                self.assertFalse(controller.recovery_required())

    def test_running_engine_refuses_acknowledgement(self):
        self.controller.start([sys.executable,"-c","import time; time.sleep(60)"],validated=True)
        with self.assertRaises(RuntimeError):
            self.controller.acknowledge_recovery()
        self.controller.stop()
        self.assertFalse(self.controller.recovery_required())

    def test_persistent_recovery(self):
        with tempfile.TemporaryDirectory() as tmp:
            lock=Path(tmp)/"owner.lock"
            first=Controller(spawn=Mock(return_value=Mock(poll=Mock(return_value=7))),lock_path=lock)
            first.start(["test"],validated=True)
            second=Controller(lock_path=lock)
            self.assertTrue(second.recovery_required())
            with self.assertRaises(RuntimeError):
                second.start(["test"],validated=True)
            self.assertTrue(second.acknowledge_recovery())
            self.assertFalse(second.recovery_required())
            try:
                second.start([sys.executable,"-c","import time; time.sleep(60)"],validated=True)
            finally:
                second.stop()
            self.assertFalse(Controller(lock_path=lock).recovery_required())

    def test_invalid_journal_blocks_launch(self):
        with tempfile.TemporaryDirectory() as tmp:
            lock=Path(tmp)/"owner.lock"
            Path(str(lock)+".state").write_text("invalid")
            spawn=Mock()
            controller=Controller(spawn=spawn,lock_path=lock)
            self.assertTrue(controller.recovery_required())
            with self.assertRaises(RuntimeError):
                controller.start(["test"],validated=True)
            spawn.assert_not_called()

    def test_acknowledgement_cannot_clear_live_owner(self):
        with tempfile.TemporaryDirectory() as tmp:
            lock=Path(tmp)/"owner.lock"
            first=Controller(lock_path=lock)
            second=Controller(lock_path=lock)
            try:
                first.start([sys.executable,"-c","import time; time.sleep(60)"],validated=True)
                with self.assertRaises(BlockingIOError):
                    second.acknowledge_recovery()
            finally:
                first.stop()

    def test_controller_crash_requires_recovery(self):
        with tempfile.TemporaryDirectory() as tmp:
            lock=Path(tmp)/"owner.lock"
            module=Path(__file__).with_name("ips-process.py").resolve()
            # Child reads stdin until the outer test closes the pipe. It
            # inherits the ownership descriptor from the controller.
            script = """
import os, runpy, subprocess, sys
Controller=runpy.run_path(sys.argv[1])["ProcessController"]
def spawn(argv, **kwargs):
    kwargs["stdin"]=sys.stdin
    return subprocess.Popen(argv, **kwargs)
controller=Controller(spawn=spawn,lock_path=sys.argv[2])
controller.start([sys.executable,"-c","import sys; sys.stdin.read()"],validated=True)
print("started",flush=True)
os._exit(17)
"""
            with subprocess.Popen([sys.executable,"-c",script,str(module),str(lock)],
                                  stdin=subprocess.PIPE,stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE) as parent:
                try:
                    self.assertEqual(parent.wait(timeout=10),17)
                    contender=Controller(lock_path=lock)
                    self.assertTrue(contender.recovery_required())
                    with self.assertRaises(BlockingIOError):
                        contender.acknowledge_recovery()
                finally:
                    parent.stdin.close()
                # The child has a bounded exit path via EOF. Retry the
                # acknowledgement only once the inherited lock is released.
                import time
                deadline=time.monotonic()+10
                while True:
                    try:
                        self.assertTrue(contender.acknowledge_recovery())
                        break
                    except BlockingIOError:
                        if time.monotonic()>=deadline:
                            raise
                        time.sleep(.05)
                self.assertFalse(contender.recovery_required())

if __name__=="__main__": unittest.main()
