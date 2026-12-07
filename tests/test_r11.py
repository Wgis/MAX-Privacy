import unittest
from engine import catalog, version
class R11(unittest.TestCase):
 def test_ml_rules_scoped(self):
  v=version('26.43.0');r=catalog();expected={'cct.ml_logger_a':['Layo;','a','(Le3h;)V'],'cct.ml_logger_b':['Lg9p;','a','(Lyk;)V']}
  for k,m in expected.items():
   self.assertEqual(v['bindings'][k]['method'],m)
   self.assertEqual(v['bindings'][k]['mode'],'void')
   self.assertEqual(v['bindings'][k]['dex'],'classes2.dex')
   self.assertIn(k,v['profiles']['research']);self.assertNotIn(k,v['profiles']['daily']);self.assertEqual(r[k]['status'],'experimental')
 def test_daily_still_unchanged(self):
  v=version('26.43.0');self.assertEqual(len(v['profiles']['daily']),31);self.assertTrue({'cct.ml_logger_a','cct.ml_logger_b'}<=set(v['profiles']['research']))
