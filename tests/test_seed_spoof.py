import unittest, zipfile, hashlib, json, os, pathlib, tempfile
from engine import version, core, require, ROOT

class SeedSpoof(unittest.TestCase):
    def test_reviewed_config(self):
        v = version('26.43.0')
        self.assertIn('seed_spoof', v)
        s = v['seed_spoof']
        tpl = ROOT / s['template']
        self.assertTrue(tpl.exists())
        t = tpl.read_text(encoding='utf-8')
        for key in ('d_sig','d_dex','d_so_arm64_v8a','d_so_armeabi_v7a','d_so_x86_64','d_so_x86'):
            self.assertIn('@CONST:%s@' % key, t)
        self.assertIn(s['class'], 'Lone/me/callssdk/CallsSdkInitializer;')
        self.assertNotIn(s['class'], {tuple(b['method'])[0] for b in v['bindings'].values()})
        self.assertIn('63b257faf70b711e3887e0abb334a32a926310677103e66debdecb1e5129fa6e', s['stock_classes_dex_sha256'])

    def test_inject(self):
        from scripts.build_spoof_dex import inject
        s = version('26.43.0')['seed_spoof']
        constants = {'d_sig': '16' * 32, 'd_dex': '01' * 32, 'd_so_arm64_v8a': '02' * 32,
                     'd_so_armeabi_v7a': '03' * 32, 'd_so_x86_64': '04' * 32, 'd_so_x86': '05' * 32}
        out = inject(ROOT / s['template'], constants)
        self.assertNotIn('@CONST:', out)
        self.assertEqual(out.count('        22t\n'), 32)   # 0x16 = 22
        neg = inject(ROOT / s['template'], {**constants, 'd_sig': 'fb' * 32})
        self.assertEqual(neg.count('        -5t\n'), 32)   # 0xfb = -5
        with self.assertRaises(Exception):
            inject(ROOT / s['template'], {'d_sig': 'zz'})

    def test_spoof_rejects_bad_input(self):
        from scripts.seed_spoof import spoof
        with tempfile.TemporaryDirectory() as d:
            empty = os.path.join(d, 'empty.apk')
            zipfile.ZipFile(empty, 'w').writestr('placeholder.txt', 'x')
            for v in ('26.43.0', '1.2.3'):
                with self.assertRaises(Exception):
                    spoof(empty, os.path.join(d, 'out-%s.apk' % v.replace('.', '_')), v,
                          os.path.join(d, 'x.dex'), os.path.join(d, 'r.json'))

    def test_configure_requires_spoof_report(self):
        from engine import configure
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, 'x.apk')
            open(p, 'wb').write(b'not an apk')
            with self.assertRaises(Exception):
                configure(p, '26.43.0', 'research', spoof_report=os.path.join(d, 'missing.json'))

if __name__ == '__main__':
    unittest.main()

class Rebrand(unittest.TestCase):
    def test_reviewed_config(self):
        v = version('26.43.0')
        self.assertIn('rebrand', v)
        rb = v['rebrand']
        self.assertTrue((ROOT / rb['icon_foreground']).exists())
        self.assertEqual((ROOT / rb['icon_foreground']).read_bytes()[:4], b'\x89PNG')
        self.assertIn(rb['about_string']['name'], ('about_app_settings_version',))
        self.assertIn('MAX-Privacy', rb['about_string']['value'])
        for u in v.get('update', []):
            self.assertIn(u['file'], ('smali/fif.smali', 'smali/e00.smali', 'smali/e6.smali'))
            self.assertTrue(u['new'].startswith('https://'))

    def test_apply_needs_decode(self):
        from scripts.rebrand_apply import apply
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(Exception):
                apply(d, '26.43.0')

    def test_configure_rebrand_requires_spoof(self):
        from engine import configure
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, 'x.apk')
            open(p, 'wb').write(b'not an apk')
            with self.assertRaises(Exception):
                configure(p, '26.43.0', 'research', rebrand_report=os.path.join(d, 'r.json'))
