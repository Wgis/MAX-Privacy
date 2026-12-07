import unittest
from scripts.dps_scan import decode
class Dps(unittest.TestCase):
 def test_known(self):
  self.assertEqual(decode('3b5c71e286012f6483042854bd183252962e39558313305e86'),'dps_auto_init_enabled')
  self.assertEqual(decode('ac5547244c3321dc577d7a83503534cf416a33c04b307bde51'),'https://trace-flow.ru')
 def test_invalid(self):
  for s in ('','abc','zzzzzzzzzz','00000000ff','00000000000'):
   self.assertIsNone(decode(s))
 def test_roundtrip(self):
  text='hello мир'.encode();k=bytes.fromhex('12ab34cd')
  self.assertEqual(decode((k+bytes(b^k[3-i%4] for i,b in enumerate(text))).hex()),text.decode())
