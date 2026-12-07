import unittest
from engine import version,catalog
class R9(unittest.TestCase):
 def test_new_rules_research_only(self):
  v=version('26.43.0'); r=catalog(); ids={'fcm.delivery_metrics','fcm.scion_events','webview.fcp_metrics'}
  self.assertTrue(ids<=set(v['profiles']['research']));self.assertFalse(ids&set(v['profiles']['daily']))
  for i in ids:self.assertEqual(r[i]['status'],'experimental')
 def test_narrow_targets(self):
  v=version('26.43.0'); expected={'fcm.delivery_metrics':('Llro;','d','(Landroid/content/Intent;)V'),'fcm.scion_events':('Llro;','e','(Ljava/lang/String;Landroid/os/Bundle;)V'),'webview.fcp_metrics':('Lk0n;','trackFcp','(J)V')}
  for i,m in expected.items():
   b=v['bindings'][i];self.assertEqual(tuple(b['method']),m);self.assertEqual(b['mode'],'void');self.assertTrue(b['new'].startswith('0e00'))
