from contextlib import closing
import json,tempfile,unittest,hashlib
from pathlib import Path
from bridge_goal_engine import GoalEngine
from bridge_managed_intake import _admit,_validate
class OriginIntegrity(unittest.TestCase):
 def test_origin_drift_rejects_manifest(self):
  with tempfile.TemporaryDirectory() as d:
   engine=GoalEngine(Path(d)/"goals.db")
   p=_validate({"schema_version":1,"objectives":[{"id":"o","title":"Fixture","root":d,"origin_conv_uuid":"11111111-1111-4111-8111-111111111111","tasks":[{"id":"t","path":"x","sha256":hashlib.sha256(b"x").hexdigest()}]}]})
   self.assertIn("o",_admit(engine,p))
   with closing(engine._connect()) as c, c:
    c.execute("UPDATE working_memory SET value_json=? WHERE objective_id='o' AND mem_key='origin_conv_uuid'",(json.dumps("22222222-2222-4222-8222-222222222222"),))
   self.assertNotIn("o",_admit(engine,p))
