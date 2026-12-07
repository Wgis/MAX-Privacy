import unittest
from engine import version,catalog,configure
from pathlib import Path
class Catalog(unittest.TestCase):
 def test_profiles(self):
  v=version('26.43.0');r=catalog();a=v['profiles']['daily'];b=v['profiles']['research'];self.assertEqual(len(a),31);self.assertEqual(len(b),53);self.assertTrue(set(a)<set(b));self.assertEqual(set(b),set(v['bindings']));self.assertEqual(set(b),set(r));self.assertEqual(len(b),len(set(b)))
  for id in b:
   x=v['bindings'][id];self.assertEqual(x['mode'],r[id]['mode']);self.assertEqual(len(x['body_sha256']),64);self.assertEqual(len(bytes.fromhex(x['old'])),len(bytes.fromhex(x['new'])))
 def test_daily_has_no_experimental_rules(self):
  v=version('26.43.0');r=catalog();self.assertTrue(all(r[i]['status']=='static_only' for i in v['profiles']['daily']))
 def test_unreviewed(self):
  with self.assertRaisesRegex(ValueError,'unapproved APK hash'):configure(Path(__file__),'26.43.0','daily')
 def test_bad_version(self):
  with self.assertRaises(ValueError):version('../26.43.0')
if __name__=='__main__':unittest.main()
