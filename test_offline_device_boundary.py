import unittest
import offline_device_boundary as b

class BoundaryTests(unittest.TestCase):
    def test_direct_adb_denied(self):
        with self.assertRaises(RuntimeError):b.audit('subprocess.Popen',('/usr/bin/adb',['adb','shell','input','keyevent','26']))
    def test_shell_adb_denied(self):
        with self.assertRaises(RuntimeError):b.audit('subprocess.Popen',('/bin/sh',['sh','-c','adb devices']))
    def test_device_ports_denied(self):
        for port in [5037,5555,9222,9333,9335]:
            with self.assertRaises(RuntimeError):b.audit('socket.connect',(None,('127.0.0.1',port)))
    def test_mock_test_server_allowed(self):b.audit('socket.connect',(None,('127.0.0.1',19876)))
    def test_normal_unit_process_allowed(self):b.audit('subprocess.Popen',('/usr/bin/python3',['python3','-c','print(1)']))
    def test_real_lifecycle_denied(self):
        with self.assertRaises(RuntimeError):b.forbid_lifecycle()

if __name__=='__main__':unittest.main()
