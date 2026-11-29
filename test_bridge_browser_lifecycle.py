from contextlib import nullcontext
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import Mock,patch
import bridge_browser_lifecycle as m

class LifecycleTests(unittest.TestCase):
    def setUp(self):
        self.e={k:True for k in ['ownership','lease','queue_idle','dedicated_headless_browser','no_pending_checkpoint','standby_preserved','no_other_task_or_recovery_binding']}
        self.v={'user':'ECLIPSE_REVIEW_ID=S3','url':'https://gemini.google.com/app/test','ready':True,'busy':False,'login':False,'draft':'','response_after_user':True,'assistant':'answer'}
    def check(self):return m.guard_live(self.e,self.v,'answer','S3',self.v['url'])
    def test_verified_live_gate(self):self.assertTrue(self.check())
    def test_active_turn_protected(self):
        self.v['busy']=True
        with self.assertRaises(m.ProtectedSession):self.check()
    def test_unknown_busy_protected(self):
        self.v.pop('busy')
        with self.assertRaises(m.ProtectedSession):self.check()
    def test_draft_protected(self):
        self.v['draft']='unsent prompt'
        with self.assertRaises(m.ProtectedSession):self.check()
    def test_unknown_draft_protected(self):
        self.v['draft']=None
        with self.assertRaises(m.ProtectedSession):self.check()
    def test_response_mismatch_protected(self):
        self.v['assistant']='partial answer'
        with self.assertRaises(m.ProtectedSession):self.check()
    def test_other_owner_protected(self):
        self.v['user']='human question'
        with self.assertRaises(m.ProtectedSession):self.check()
    def test_foreground_or_recovery_evidence_protected(self):
        for name in ['headless','no_recovery_binding','queue_idle']:
            self.e[name]=False
            with self.assertRaises(m.ProtectedSession):self.check()
            self.e.pop(name)
    def test_unknown_proof_is_protected(self):
        self.e['lease']=None
        with self.assertRaises(m.ProtectedSession):self.check()
    def test_missing_evidence_is_protected(self):
        self.e.pop('queue_idle')
        with self.assertRaises(m.ProtectedSession):self.check()
    def test_navigated_target_protected(self):
        with self.assertRaises(m.ProtectedSession):m.guard_live(self.e,self.v,'answer','S3','https://gemini.google.com/app/other')
    def test_authentication_wall_protected(self):
        self.v['login']=True
        with self.assertRaises(m.ProtectedSession):self.check()
    def test_response_order_required(self):
        self.v['response_after_user']=False
        with self.assertRaises(m.ProtectedSession):self.check()
    def db(self):
        c=sqlite3.connect(':memory:');c.execute('CREATE TABLE queue(id,status,doc_synced,completed_at,result)');return c
    def test_missing_or_unsynced_receipt(self):
        with self.db() as c:
            with self.assertRaises(m.ProtectedSession):m.read_receipt(c)
            c.execute('INSERT INTO queue VALUES(?,?,?,?,?)',(m.RECEIPT,'COMPLETED',0,1,'{}'))
            with self.assertRaises(m.ProtectedSession):m.read_receipt(c)
    def test_failed_run_is_not_completion(self):
        with self.db() as c:
            result={'status':'completed','result':{'exit_code':1,'timeout_or_output_limit':False}}
            c.execute('INSERT INTO queue VALUES(?,?,?,?,?)',(m.RECEIPT,'COMPLETED',1,1,json.dumps(result)))
            with self.assertRaises(m.ProtectedSession):m.read_receipt(c)
    def test_saved_success_receipt(self):
        with self.db() as c:
            result={'status':'completed','result':{'exit_code':0,'timeout_or_output_limit':False}}
            c.execute('INSERT INTO queue VALUES(?,?,?,?,?)',(m.RECEIPT,'COMPLETED',1,1,json.dumps(result)))
            self.assertEqual(m.read_receipt(c),1)
    def test_other_running_or_queued_work_protected(self):
        with self.db() as c:
            c.execute("INSERT INTO queue VALUES('self','RUNNING',0,0,'{}')")
            self.assertTrue(m._queue_idle(c,'self'))
            c.execute("INSERT INTO queue VALUES('other','QUEUED',0,0,'{}')")
            self.assertFalse(m._queue_idle(c,'self'))
    def test_other_binding_preserves_recovery(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);spec=root/'s3';spec.mkdir();other=root/'collaboration';other.mkdir();(other/'binding.json').write_text('{"target":"ABC"}')
            self.assertFalse(m.no_other_binding('ABC',spec));self.assertTrue(m.no_other_binding('XYZ',spec))
    def test_provider_lock_is_exclusive(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/'provider.lock';p.touch()
            with m.session_lock(p):
                with self.assertRaises(BlockingIOError):
                    with m.session_lock(p):pass
    def test_large_checkpoint_is_streamed_and_still_protects_reference(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);spec=root/'s3';spec.mkdir();other=root/'collaboration';other.mkdir();p=other/'task-checkpoint.json'
            p.write_bytes(b'x'*500000)
            self.assertTrue(m.no_other_binding('ABC',spec))
            p.write_bytes(b'x'*65535+b'ABC'+b'x'*500000)
            self.assertFalse(m.no_other_binding('ABC',spec))
    def test_gate_failure_never_calls_close(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);spec=root/'s3';spec.mkdir();(spec/'binding.json').write_text(json.dumps({'gemini':{'target_id':'ABC'}}));(spec/'provider-9333-ABC.lock').touch()
            db=root/'queue.db';sqlite3.connect(db).close();cdp=Mock()
            imports=(None,None,lambda:nullcontext(),cdp,None,Mock())
            with patch.object(m,'S3',spec),patch.object(m,'QUEUE',db),patch.object(m,'_imports',return_value=imports),patch.object(m,'_inspect',side_effect=m.ProtectedSession('active')):
                with self.assertRaises(m.ProtectedSession):m.cleanup('self',root/'state')
            cdp.assert_not_called()
    def test_unverified_retirement_record_rejected(self):
        with self.assertRaises(m.ProtectedSession):m.record_retired({'event':'prepared'})
    def test_verified_retirement_preserves_checkpoint_hashes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);spec=root/'s3';spec.mkdir();(spec/'reply.txt').write_text('answer');(spec/'binding.json').write_text('{}')
            result={'event':'cleanup_verified','response_and_binding_unchanged':True,'target_id':'ABC','at':1}
            with patch.object(m,'S3',spec):
                m.record_retired(result,root/'state');self.assertEqual(m.retired_record(root/'state')['target_id'],'ABC')
    def test_duplicate_or_uncertain_retirement_never_imports_browser(self):
        with tempfile.TemporaryDirectory() as tmp:
            state=Path(tmp);(state/'retired-session.json').write_text('corrupt')
            with patch.object(m,'_imports') as browser:
                with self.assertRaises(m.ProtectedSession):m.cleanup(state=state)
                browser.assert_not_called()
    def test_async_close_is_observed_without_another_close(self):
        http=Mock(side_effect=[[{'id':'S3'},{'id':'home'}],[{'id':'home'}]])
        waits=[];self.assertTrue(m.observe_closed(http,'S3',['home'],sleep=waits.append));self.assertEqual(waits,[0.1])
        self.assertTrue(all(c.args==(9333,'/json/list') for c in http.call_args_list))
    def test_unsettled_close_is_bounded(self):
        http=Mock(return_value=[{'id':'S3'},{'id':'home'}]);waits=[]
        with self.assertRaises(m.ProtectedSession):m.observe_closed(http,'S3',['home'],attempts=3,sleep=waits.append)
        self.assertEqual(http.call_count,3);self.assertEqual(len(waits),2)
    def test_missing_standby_blocks_verification(self):
        with self.assertRaises(m.ProtectedSession):m.observe_closed(Mock(return_value=[]),'S3',['home'],sleep=lambda _:None)
    def test_pending_close_intent_blocks_replay(self):
        with tempfile.TemporaryDirectory() as tmp:
            state=Path(tmp);m.record_attempt({'target_id':'ABC'},state)
            with self.assertRaises(FileExistsError):m.record_attempt({'target_id':'ABC'},state)
            with patch.object(m,'_imports') as browser:
                with self.assertRaises(m.ProtectedSession):m.cleanup(state=state)
                browser.assert_not_called()

if __name__=='__main__':unittest.main()
