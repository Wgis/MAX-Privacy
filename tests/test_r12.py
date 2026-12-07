import unittest
from engine import catalog, version
class R12(unittest.TestCase):
 def test_video_scope(self):
  v=version('26.43.0'); c=catalog(); targets={'video.event_dispatch':'b','video.play_report':'l','video.live_coverage':'p','video.record_coverage':'q'}
  for id,m in targets.items():
   b=v['bindings'][id];self.assertEqual(b['method'][:2],['Lgvo;',m]);self.assertEqual(b['dex'],'classes3.dex');self.assertEqual(b['mode'],'void');self.assertEqual(c[id]['status'],'experimental');self.assertIn(id,v['profiles']['research']);self.assertNotIn(id,v['profiles']['daily']);self.assertTrue(b['new'].startswith('0e00'))
 def test_shared_video_and_transport_preserved(self):
  v=version('26.43.0'); targets={tuple(b['method'][:2]) for b in v['bindings'].values()};self.assertNotIn(('Lgvo;','r'),targets);self.assertNotIn(('Ltr2;','run'),targets);self.assertNotIn(('Ly;','invoke'),targets);self.assertNotIn(('Lri;','run'),targets);self.assertNotIn(('Ldt;','d'),targets);self.assertEqual(len(v['profiles']['daily']),31)
