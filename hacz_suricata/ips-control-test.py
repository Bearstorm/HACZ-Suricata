import runpy
import unittest
from pathlib import Path
from unittest.mock import Mock
Control=runpy.run_path(str(Path(__file__).with_name("ips-control.py")))["Control"]

class ControlTests(unittest.TestCase):
    def setUp(self):
        self.controller=Mock()
        self.controller.status.return_value={"state":"stopped","exit_code":None}
        self.controller.recovery_required.return_value=False
        self.launch=Mock()
        self.deactivate=Mock()
    def control(self,enabled=True):
        return Control(self.controller,enabled=enabled,launch=self.launch,deactivate=self.deactivate)
    def test_disabled_default(self):
        c=Control(self.controller,launch=self.launch)
        self.assertFalse(c.status()["activation_available"])
        for action in ("start","stop","deactivate","acknowledge"):
            with self.assertRaises(PermissionError): c.execute(action)
        self.launch.assert_not_called()
        self.controller.stop.assert_not_called()
        self.controller.acknowledge_recovery.assert_not_called()
    def test_start(self):
        self.control().execute("start")
        self.launch.assert_called_once_with()
    def test_recovery_blocks_start(self):
        self.controller.recovery_required.return_value=True
        with self.assertRaises(RuntimeError): self.control().execute("start")
        self.launch.assert_not_called()
    def test_running(self):
        self.controller.status.return_value={"state":"running","exit_code":None}
        c=self.control()
        for action in ("start","acknowledge"):
            with self.assertRaises(RuntimeError): c.execute(action)
        c.execute("deactivate")
        self.deactivate.assert_called_once_with()
        c.execute("stop")
        self.controller.stop.assert_called_once_with()
    def test_unknown_action(self):
        for action in (None,{}, "restart", "start --arg"):
            with self.assertRaises(ValueError): self.control().execute(action)
        self.launch.assert_not_called()
    def test_acknowledge_never_starts(self):
        self.control().execute("acknowledge")
        self.controller.acknowledge_recovery.assert_called_once_with()
        self.launch.assert_not_called()
    def test_no_owned_engine(self):
        for action in ("stop","deactivate"):
            with self.assertRaises(RuntimeError): self.control().execute(action)
        self.deactivate.assert_not_called()
        self.controller.stop.assert_not_called()
    def test_approval_requires_enabled_healthy_owned_engine(self):
        approve=Mock(return_value=[])
        approvals={123:"a"*64}
        disabled=Control(self.controller,approve=approve)
        with self.assertRaises(PermissionError):
            disabled.apply_approvals(approvals)
        enabled=Control(self.controller,enabled=True,approve=approve)
        with self.assertRaises(RuntimeError):
            enabled.apply_approvals(approvals)
        self.controller.status.return_value={"state":"running","exit_code":None}
        self.controller.recovery_required.return_value=True
        with self.assertRaises(RuntimeError):
            enabled.apply_approvals(approvals)
        approve.assert_not_called()
        self.controller.recovery_required.return_value=False
        self.assertEqual(enabled.apply_approvals(approvals),[])
        approve.assert_called_once_with(approvals)

    def test_storage_pressure_blocks_start_and_approval_but_not_deactivation(self):
        health=Mock(return_value=False)
        approve=Mock()
        c=Control(self.controller,enabled=True,launch=self.launch,
                  deactivate=self.deactivate,approve=approve,storage_ok=health)
        with self.assertRaises(RuntimeError): c.execute("start")
        self.launch.assert_not_called()
        self.controller.status.return_value={"state":"running","exit_code":None}
        self.assertFalse(c.storage_check())
        with self.assertRaises(RuntimeError): c.apply_approvals({})
        approve.assert_not_called()
        c.execute("deactivate")
        self.deactivate.assert_called_once_with()
        self.controller.stop.assert_not_called()
        health.return_value=True
        self.assertTrue(c.storage_check())
        c.apply_approvals({})
        approve.assert_called_once_with({})

    def test_storage_probe_failure(self):
        c=Control(self.controller,enabled=True,launch=self.launch,
                  storage_ok=Mock(side_effect=OSError("disk")))
        self.assertFalse(c.storage_check())
        with self.assertRaises(RuntimeError): c.execute("start")
        self.launch.assert_not_called()

    def test_readiness_and_confirmed_policy_state(self):
        ready=Mock(return_value={"ready":False,"reason":"missing_rules"})
        approve=Mock(return_value=[124])
        c=Control(self.controller,enabled=True,launch=self.launch,
                  deactivate=self.deactivate,approve=approve,readiness=ready)
        self.assertFalse(c.status()["activation_available"])
        self.assertEqual(c.status()["readiness_reason"],"missing_rules")
        ready.return_value={"ready":True,"reason":"ready"}
        self.assertTrue(c.status()["activation_available"])
        self.launch.side_effect=lambda:self.controller.status.configure_mock(return_value={"state":"running"})
        c.execute("start")
        self.assertEqual(c.status()["policy_state"],"detection")
        c.apply_approvals({123:"a"*64,124:"b"*64})
        self.assertEqual(c.status()["approved_rules"],{123:"a"*64})
        self.assertEqual(c.status()["policy_state"],"blocking")
        approve.side_effect=RuntimeError("reload uncertain")
        with self.assertRaises(RuntimeError): c.apply_approvals({})
        self.assertEqual(c.status()["policy_state"],"unknown")
        self.assertIsNone(c.status()["approved_rules"])
        c.execute("deactivate")
        self.assertEqual(c.status()["policy_state"],"detection")

    def test_stale_policy_revision(self):
        approve=Mock(return_value=[])
        c=Control(self.controller,enabled=True,launch=self.launch,
                  deactivate=self.deactivate,approve=approve)
        self.launch.side_effect=lambda:self.controller.status.configure_mock(return_value={"state":"running"})
        c.execute("start")
        revision=c.status()["policy_revision"]
        c.apply_approvals({123:"a"*64},expected_revision=revision)
        with self.assertRaises(RuntimeError):
            c.apply_approvals({},expected_revision=revision)
        approve.assert_called_once_with({123:"a"*64})
        current=c.status()["policy_revision"]
        c.execute("deactivate")
        self.assertNotEqual(c.status()["policy_revision"],current)

    def test_shutdown_only_stops_owned_process(self):
        c=self.control(False)
        c.shutdown()
        self.controller.stop.assert_called_once_with()
        self.launch.assert_not_called()
        self.deactivate.assert_not_called()

if __name__=="__main__": unittest.main()
