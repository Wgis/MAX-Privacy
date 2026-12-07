import unittest
from engine import catalog,version
class R10(unittest.TestCase):
 def test_research_only(self):
  v=version('26.43.0'); c=catalog(); ids={'webview.disable_config_tls_skip','max_stats.metric_producer'}
  self.assertTrue(ids<=set(v['profiles']['research']));self.assertFalse(ids&set(v['profiles']['daily']))
  for i in ids:self.assertEqual(c[i]['status'],'experimental')
 def test_tls_gate_contract(self):
  b=version('26.43.0')['bindings']['webview.disable_config_tls_skip'];self.assertEqual(b['method'],['Lcxa;','e0','()Z']);self.assertEqual(b['mode'],'false');self.assertTrue(b['new'].startswith('12000f00'))
 def test_metrics_producer_contract(self):
  b=version('26.43.0')['bindings']['max_stats.metric_producer'];self.assertEqual(b['method'][:2],['Lln6;','a']);self.assertEqual(b['mode'],'void');self.assertTrue(b['new'].startswith('0e00'))
