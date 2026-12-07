import unittest, zipfile, hashlib, io, pathlib, tempfile, os
from engine import version, core, require

ROOT = pathlib.Path(__file__).resolve().parents[1]

class SeedSpoof(unittest.TestCase):
    def test_reviewed_pin(self):
        v = version('26.43.0')
        self.assertIn('seed_spoof', v)
        s = v['seed_spoof']
        dex = (ROOT / 'seed-spoof' / '26.43.0' / 'classes.dex').read_bytes()
        self.assertEqual(core.sha(dex), s['classes_dex_sha256'])
        self.assertNotEqual(s['classes_dex_sha256'], s['stock_classes_dex_sha256'])
        self.assertEqual(dex[:4], b'dex\n')
        self.assertEqual(core.u32(dex, 32), len(dex))
        self.assertIn(s['dex'], v['dex_sha256'])
        self.assertEqual(v['dex_sha256'][s['dex']], s['classes_dex_sha256'])
        self.assertTrue((ROOT / s['smali']).exists())
        self.assertTrue((ROOT / s['constants']).exists())
        # binding methods must survive the rebuild untouched semantically
        self.assertNotIn(s['class'], {tuple(b['method'])[0] for b in v['bindings'].values()})

    def test_spoof_rejects_bad_input(self):
        from scripts.seed_spoof import spoof
        with tempfile.TemporaryDirectory() as d:
            empty = os.path.join(d, 'empty.apk')
            zipfile.ZipFile(empty, 'w').writestr('placeholder.txt', 'x')
            for v in ('26.43.0', '1.2.3'):
                with self.assertRaises(Exception):
                    spoof(empty, os.path.join(d, 'out-%s.apk' % v.replace('.', '_'), ), v)

    def test_configure_spoofed_requires_reviewed_version(self):
        from engine import configure
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, 'x.apk')
            open(p, 'wb').write(b'not an apk')
            with self.assertRaises(Exception):
                configure(p, '26.43.0', 'research', spoofed=True)

if __name__ == '__main__':
    unittest.main()
