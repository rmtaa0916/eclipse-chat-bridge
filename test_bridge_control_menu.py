import unittest,sys,os,io,json,sqlite3,tempfile,types,runpy,ast
from pathlib import Path
from contextlib import closing,redirect_stdout
from unittest.mock import Mock,patch
STAGE=Path(__file__).resolve().parent
PRODUCTION=Path('/root/projects/eclipse-chat-bridge')
sys.path[:0]=[str(STAGE),str(PRODUCTION)]
import bridge_control_menu as m
import watch
class MenuTests(unittest.TestCase):
 def setUp(self):
  self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
  self.root=Path(self.tmp.name);self.db=self.root/'queue.db'
  with closing(sqlite3.connect(self.db,isolation_level=None)) as c:
   c.execute('create table queue(id text primary key,doc_id text,status text,action text,enqueued_at real,started_at real,completed_at real,doc_synced integer,result text)')
   c.execute('insert into queue values(?,?,?,?,?,?,?,?,?)',('request_aaa','docA','COMPLETED','run',1,2,3,1,'{"status":"completed"}'))
   c.execute('insert into queue values(?,?,?,?,?,?,?,?,?)',('request_bbb','docB','RUNNING','run',4,5,None,0,None))
  self.queue=m.QueueView(self.db);self.output=[]
  self.ui=types.SimpleNamespace(run_live_monitor=Mock())
  self.health=patch.object(m.bridge,'health_snapshot',return_value={'service':'RUNNING','watcher_count':1,'heartbeat':'FRESH'});self.health.start();self.addCleanup(self.health.stop)
  self.rootpatch=patch.object(watch,'ROOT',self.root);self.rootpatch.start();self.addCleanup(self.rootpatch.stop)
  (self.root/'project').mkdir();(self.root/'project/file.txt').write_text('hello')
  (self.root/'project/.env').write_text('dummy fixture')
 def menu(self,answers=(),client=None,configured=None):
  it=iter(answers)
  return m.Menu(self.ui,ask=lambda p:next(it),out=self.output.append,
    configured=configured or [('ChatGPT','docA')],queue=self.queue,client=client)
 def test_registry_covers_installed_requests_and_native_commands(self):
  self.assertEqual(set(m.REQUEST_ACTIONS),{'list_files','read_file','run','context_snapshot','context_overview','context_search','read_result','find_result'})
  features={v for values in m.FEATURES.values() for v in values}
  self.assertTrue({'start','restart','stop','status','doctor','logs','ui','setup','run','supervise','queue_status','request_status','read_result','find_result','test','doc','once'}<=features)
 def test_root_keep_running(self):self.assertEqual(self.menu(['k']).run(),78)
 def test_root_exit_and_stop(self):self.assertEqual(self.menu(['q']).run(),0)
 def test_restart_handoff(self):self.assertEqual(self.menu(['2','2']).run(),75)
 def test_stop_handoff(self):self.assertEqual(self.menu(['2','3']).run(),76)
 def test_start_handoff(self):self.assertEqual(self.menu(['2','1']).run(),77)
 def test_submenu_back_returns_to_root(self):self.assertEqual(self.menu(['2','0','k']).run(),78)
 def test_dashboard_returns_to_menu(self):
  self.assertEqual(self.menu(['1','k']).run(),78);self.ui.run_live_monitor.assert_called_once()
 def test_all_categories_visible(self):
  self.menu(['k']).run()
  for text in ('Queue & request status','Saved results','Request tools','Storage & maintenance','Logs & checks','Help, setup & advanced'):
   self.assertTrue(any(text in line for line in self.output),text)
 def test_invalid_navigation_does_not_dispatch(self):self.assertEqual(self.menu(['invalid','k']).run(),78)
 def test_queue_view_is_read_only(self):
  before=self.db.read_bytes();self.assertEqual(self.queue.get_stats()['running'],1)
  self.assertEqual(self.queue.get_request('request_aaa')['doc_id'],'docA')
  self.assertEqual(before,self.db.read_bytes())
 def test_recent_requests_scoped_to_provider(self):
  self.assertEqual([r['id'] for r in self.queue.recent('docA')],['request_aaa'])
 def test_cross_document_status_not_found(self):
  reply=m.status_panel.snapshot(self.queue,'docA',{'id':'query_aaa','action':'request_status','request_id':'request_bbb'},1)
  self.assertEqual(reply['status'],'NOT_FOUND')
 def test_scoped_receipt_refuses_other_provider(self):
  with self.assertRaises(ValueError):self.menu().scoped_row('request_bbb','docA')
 def test_missing_database_not_created(self):
  path=self.root/'missing.db'
  with self.assertRaises(sqlite3.OperationalError):m.QueueView(path).get_stats()
  self.assertFalse(path.exists())
 def test_build_all_request_actions(self):
  folder=str(self.root/'project');filename=str(self.root/'project/file.txt')
  samples={'list_files':{'path':folder},'read_file':{'path':filename},'run':{'cwd':folder,'script':'echo test'},
    'context_snapshot':{'project':'project','goal':'Understand the flow'},'context_overview':{'cwd':folder},
    'context_search':{'cwd':folder,'query':'flow'},'read_result':{'source_id':'request_aaa'},
    'find_result':{'source_id':'request_aaa','query':'test'}}
  for action,fields in samples.items():
   with self.subTest(action=action):
    result=m.build_request(action,fields);self.assertEqual(result['action'],action);self.assertTrue(m.status_panel.valid_id(result['id']))
 def test_credential_file_rejected(self):
  with self.assertRaises(ValueError):m.build_request('read_file',{'path':str(self.root/'project/.env')})
 def test_outside_project_root_rejected(self):
  with self.assertRaises(ValueError):m.build_request('list_files',{'path':'/tmp'})
 def test_unknown_action_rejected(self):
  with self.assertRaises(ValueError):m.build_request('delete_file',{})
 def test_invalid_request_limits_rejected(self):
  with self.assertRaises(ValueError):m.build_request('run',{'cwd':str(self.root),'script':'echo','timeout_seconds':999})
  with self.assertRaises(ValueError):m.build_request('read_file',{'path':str(self.root/'project/file.txt'),'line_count':999})
 def test_context_snapshot_path_escape_rejected(self):
  with self.assertRaises(ValueError):m.build_request('context_snapshot',{'project':'../project','goal':'test'})
 def test_invalid_saved_search_rejected(self):
  with self.assertRaises(ValueError):m.build_request('find_result',{'source_id':'request_aaa','query':'x'})
 def test_request_submission_guarded_and_marked(self):
  client=types.SimpleNamespace(append_doc=Mock(return_value=True));menu=self.menu(client=client)
  req=m.build_request('list_files',{'path':str(self.root)})
  with patch.object(watch,'get_doc_metadata',return_value={'revisionId':'rev1'}):
   self.assertEqual(menu.submit(('ChatGPT','docA'),req),req['id'])
  args,kwargs=client.append_doc.call_args
  self.assertEqual(args[0],'docA');self.assertIn('<<<ECLIPSE_BRIDGE_REQUEST_V1>>>',args[1]);self.assertEqual(kwargs['required_revision_id'],'rev1')
 def test_gemini_uses_own_protocol(self):
  client=types.SimpleNamespace(append_doc=Mock(return_value=True));menu=self.menu(client=client,configured=[('Gemini','docB')])
  with patch.object(watch,'get_doc_metadata',return_value={'revisionId':'rev2'}):
   menu.submit(('Gemini','docB'),m.build_request('list_files',{'path':str(self.root)}))
  self.assertIn('<<<ECLIPSE_GEMINI_REQUEST_V1>>>',client.append_doc.call_args.args[1])
 def test_missing_revision_never_submits(self):
  client=types.SimpleNamespace(append_doc=Mock(return_value=True));menu=self.menu(client=client)
  with patch.object(watch,'get_doc_metadata',return_value=None):
   with self.assertRaises(RuntimeError):menu.submit(('ChatGPT','docA'),m.build_request('list_files',{'path':str(self.root)}))
  client.append_doc.assert_not_called()
 def test_uncertain_submission_not_retried(self):
  client=types.SimpleNamespace(append_doc=Mock(return_value=False));menu=self.menu(client=client)
  with patch.object(watch,'get_doc_metadata',return_value={'revisionId':'r1'}):
   with self.assertRaises(RuntimeError):menu.submit(('ChatGPT','docA'),m.build_request('list_files',{'path':str(self.root)}))
  self.assertEqual(client.append_doc.call_count,1)
 def test_unconfigured_provider_never_submits(self):
  client=types.SimpleNamespace(append_doc=Mock(return_value=True))
  with self.assertRaises(ValueError):self.menu(client=client).submit(('Gemini','docB'),{'id':'request_aaa','action':'list_files','path':str(self.root)})
  client.append_doc.assert_not_called()
 def test_cross_document_saved_result_not_submitted(self):
  client=types.SimpleNamespace(append_doc=Mock(return_value=True))
  with self.assertRaises(ValueError):self.menu(client=client).submit(('ChatGPT','docA'),{'id':'request_aaa','action':'read_result','source_id':'request_bbb'})
  client.append_doc.assert_not_called()
 def test_display_is_bounded(self):
  self.menu().show('x'*20000);self.assertLess(len(self.output[-1]),16100)
 def test_housekeeping_is_preview_only(self):
  menu=self.menu(['']);menu.client_override=object()
  with patch('bridge_housekeeping_auto.maintain',return_value={'status':'DRY_RUN'}) as action:
   menu.housekeeping()
  self.assertFalse(action.call_args.kwargs['apply'])
class NativeMenuTests(unittest.TestCase):
 def setUp(self):
  self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
  source=Path('/data/data/com.termux/files/usr/bin/BRIDGE') if (STAGE==PRODUCTION and Path('/data/data/com.termux/files/usr/bin/BRIDGE').exists()) else STAGE/'bin/BRIDGE-managed'
  g=runpy.run_path(str(source),run_name='native_menu_test');self.g=g['_lc_managed_main'].__globals__
  self.g['_LC_DEFAULT']=True;self.g['_LC_ROOT']=str(Path(self.tmp.name)/'usr')
  self.g['_lc_os']=types.SimpleNamespace(environ={})
  self.start=Mock(return_value=True);self.g['ensure_started']=self.start
  self.stop=Mock(return_value=True);self.g['_lc_shutdown']=self.stop
  self.restart=Mock(return_value=0);self.g['_lc_restart_locked']=self.restart
 def run_codes(self,codes):
  self.g['main']=Mock(side_effect=codes)
  with redirect_stdout(io.StringIO()):return self.g['_lc_managed_main']()
 def test_menu_restart_reuses_own_console_lock(self):
  self.assertEqual(self.run_codes([75,78]),0);self.restart.assert_called_once();self.stop.assert_not_called()
 def test_menu_stop_returns_to_menu(self):
  self.assertEqual(self.run_codes([76,78]),0);self.stop.assert_called_once()
 def test_menu_start_returns_to_menu(self):
  self.assertEqual(self.run_codes([77,78]),0);self.assertEqual(self.start.call_count,2);self.stop.assert_not_called()
 def test_keep_service_does_not_stop(self):
  self.assertEqual(self.run_codes([78]),0);self.stop.assert_not_called()
 def test_default_exit_retains_managed_stop(self):
  self.assertEqual(self.run_codes([0]),0);self.stop.assert_called_once()
 def test_failed_start_still_opens_diagnostics_menu(self):
  self.start.return_value=False;self.assertEqual(self.run_codes([78]),0)
  self.assertIn('did not start',self.g['_lc_os'].environ['ECLIPSE_BRIDGE_MENU_NOTICE'])
 def test_failed_restart_does_not_claim_success(self):
  self.restart.return_value=1;self.assertEqual(self.run_codes([75,78]),0)
  self.assertIn('deferred or unverified',self.g['_lc_os'].environ['ECLIPSE_BRIDGE_MENU_NOTICE'])

class EntryPointTests(unittest.TestCase):
 def test_debian_adapter_uses_native_owner_without_nested_login(self):
  def owner():
   return owner.__globals__["main"]()
  with patch.dict(owner.__globals__,{"_LC_DEFAULT":False,"main":None}), \
       patch("runpy.run_path",return_value={"_lc_managed_main":owner}), \
       patch.object(m.subprocess,"call",return_value=78) as call:
   self.assertEqual(m.managed_console(),78)
   self.assertTrue(owner.__globals__["_LC_DEFAULT"])
  argv=call.call_args.args[0]
  self.assertEqual(argv[0],sys.executable)
  self.assertEqual(argv[1],str(Path(m.__file__).resolve().parent/"bridge_ui.py"))
  self.assertNotIn("proot-distro"," ".join(argv))
 def test_legacy_menu_routes_to_managed_adapter(self):
  source=PRODUCTION/"bin/eclipse-bridge" if STAGE==PRODUCTION else STAGE/"bin/eclipse-bridge"
  text=source.read_text()
  body=text.split("cmd_menu() {",1)[1].split("\n}",1)[0]
  self.assertIn('bridge_control_menu.py" --managed',body)
 def test_native_menu_alias_uses_full_ui(self):
  source=Path("/data/data/com.termux/files/usr/bin/BRIDGE") if (STAGE==PRODUCTION and Path("/data/data/com.termux/files/usr/bin/BRIDGE").exists()) else STAGE/"bin/BRIDGE-managed"
  ns=runpy.run_path(str(source),run_name="menu_alias_test");g=ns["main"].__globals__
  call=Mock(return_value=0);g["subprocess"]=types.SimpleNamespace(call=call)
  g["ensure_started"]=Mock(return_value=True)
  self.assertEqual(g["main"](["menu"]),0)
  self.assertEqual(call.call_args.args[0][-1],"ui")

if __name__=='__main__':unittest.main()
