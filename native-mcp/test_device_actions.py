import importlib.util
from pathlib import Path
import tempfile
import unittest
from types import SimpleNamespace

spec=importlib.util.spec_from_file_location("device_actions",Path(__file__).with_name("device_actions.py"))
a=importlib.util.module_from_spec(spec)
spec.loader.exec_module(a)

class Fake:
    def __init__(self,awake=True,unlocked=True):
        self.awake,self.unlocked=awake,unlocked
        self.wakes=0
        self.sleeps=0
    def state(self):
        return SimpleNamespace(awake=self.awake,authenticated=self.unlocked if self.awake else None)
    def current_user(self): return "0"
    def screen_unlocked(self,user): return self.unlocked
    def wake(self): self.wakes+=1;self.awake=True
    def sleep_display(self): self.sleeps+=1;self.awake=False
    def sleep_observation(self):
        return a.SleepObservation("Awake" if self.awake else "Asleep",2 if self.awake else 1,1,1,1,True)

class Actions(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)/"operations"
        self.lease=Path(self.temp.name)/"lifecycle.lock"
    def call(self,f,name,args):
        return a.execute({"name":name,"arguments":args},backend=f,root=self.root,lease=self.lease,sleep=lambda _:None)
    def test_status_readonly(self):
        f=Fake()
        assert self.call(f,"device_status",{})["state"]=="OBSERVED"
        self.assertEqual(f.wakes,0)
    def test_wake_only_if_asleep(self):
        f=Fake()
        r=self.call(f,"device_wake",{"operation_id":"wake-12345678"})
        self.assertEqual(r["state"],"READY")
        self.assertEqual(f.wakes,0)
    def test_wake_duplicate_no_replay(self):
        f=Fake(awake=False)
        r={"operation_id":"wake-12345678"}
        self.assertEqual(self.call(f,"device_wake",r)["state"],"READY")
        self.assertEqual(self.call(f,"device_wake",r)["state"],"READY")
        self.assertEqual(f.wakes,1)
    def test_prepare_owner_unlock_required(self):
        f=Fake(unlocked=False)
        r=self.call(f,"device_prepare",{"operation_id":"prep-12345678","requirement":"authenticated"})
        self.assertEqual(r["state"],"WAITING_AUTHENTICATION")
        self.assertEqual(f.wakes,0)
        f.unlocked=True
        r=self.call(f,"device_prepare",{"operation_id":"prep-12345678","requirement":"authenticated"})
        self.assertEqual(r["state"],"READY")
        self.assertTrue(r["resumed"])
    def test_conflicting_fingerprint(self):
        f=Fake()
        self.call(f,"device_prepare",{"operation_id":"prep-12345678","requirement":"awake"})
        r=self.call(f,"device_wake",{"operation_id":"prep-12345678"})
        self.assertEqual(r["state"],"OPERATION_CONFLICT")
    def test_unknown_replay_never_reexecuted(self):
        f=Fake()
        a._save(self.root,"wake-12345678",{"fingerprint":a._digest("device_wake",{"operation_id":"wake-12345678"}),"state":"STARTED"})
        self.assertEqual(self.call(f,"device_wake",{"operation_id":"wake-12345678"})["state"],"OPERATION_UNCERTAIN_NO_REPLAY")
        self.assertEqual(f.wakes,0)
    def test_restore_without_owned_wake(self):
        f=Fake()
        self.call(f,"device_prepare",{"operation_id":"prep-12345678","requirement":"awake"})
        r=self.call(f,"device_restore",{"operation_id":"prep-12345678"})
        self.assertEqual(r["state"],"NOT_REQUIRED")
        self.assertEqual(f.sleeps,0)
    def test_invalid_id(self):
        f=Fake()
        self.assertEqual(self.call(f,"device_wake",{"operation_id":"../escape"})["state"],"INVALID_OPERATION_ID")
    def test_duplicate_reply_retains_iserror(self):
        f=Fake()
        args={"operation_id":"wake-duplicate-12241"}
        self.call(f,"device_wake",args)
        replay=self.call(f,"device_wake",args)
        self.assertFalse(replay["isError"])
        self.assertTrue(replay["duplicate"])
        self.assertEqual(f.wakes,0)
    def test_duplicate_failure_retains_iserror(self):
        f=Fake()
        args={"operation_id":"wake-failure-12241"}
        a._save(self.root,args["operation_id"],{
            "fingerprint":a._digest("device_wake",args),
            "state":"READINESS_UNAVAILABLE", "woke":False})
        replay=self.call(f,"device_wake",args)
        self.assertTrue(replay["isError"])
        self.assertTrue(replay["duplicate"])
    def test_restore_namespace_cannot_collide_with_caller_ids(self):
        f=Fake()
        self.call(f,"device_prepare",{"operation_id":"prep-collision-12241","requirement":"awake"})
        self.call(f,"device_wake",{"operation_id":"restore-prep-collision-12241"})
        result=self.call(f,"device_restore",{"operation_id":"prep-collision-12241"})
        self.assertEqual(result["state"],"NOT_REQUIRED")
        self.assertEqual(f.sleeps,0)
    def test_owned_wake_restore(self):
        f=Fake(awake=False)
        self.assertEqual(self.call(f,"device_prepare",{
            "operation_id":"prep-owned-12241","requirement":"awake"})["state"],"READY")
        result=self.call(f,"device_restore",{"operation_id":"prep-owned-12241"})
        self.assertEqual(result["state"],"RESTORED")
        self.assertEqual(f.sleeps,1)
    def test_restore_duplicate(self):
        f=Fake()
        self.call(f,"device_prepare",{"operation_id":"prep-12345678","requirement":"awake"})
        self.call(f,"device_restore",{"operation_id":"prep-12345678"})
        r=self.call(f,"device_restore",{"operation_id":"prep-12345678"})
        self.assertTrue(r["duplicate"])
        self.assertEqual(f.sleeps,0)

if __name__=="__main__": unittest.main()
