"""Regression gate for the shared build entry point: engine.build runs verify
internally and must reject a corrupted result BEFORE publishing (no output,
no ledger, no stale temp files). This justifies running the candidate build
without an immediately repeated standalone `engine.py verify` step in CI.
"""
import pathlib, tempfile, unittest, zipfile
from unittest import mock
import engine

def make_apk(path,manifest=b'android-manifest-bytes'):
    with zipfile.ZipFile(path,'w') as z:
        z.writestr('AndroidManifest.xml',manifest)
        z.writestr('classes.dex',b'dex\n035\x00payload')

def fake_engine_build(core_patch_writes):
    """Patch engine.core.patch with a fake that copies src (optionally corrupted)
    and writes a valid ledger, then run engine.build."""
    def fake_patch(src,out,profile,ledger,**kw):
        data=pathlib.Path(src).read_bytes()
        pathlib.Path(out).write_bytes(core_patch_writes(data))
        engine.write(ledger,{'version':'26.43.0','profile':'base','input_sha256':engine.digest(src),
                             'output_sha256':engine.digest(out),'patches':[],'removed_permissions':[]})
    return fake_patch

class EngineBuildGate(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.d=pathlib.Path(self.tmp.name)
        self.src=self.d/'in.apk';make_apk(self.src)
        self.out=self.d/'unsigned.apk';self.ledger=self.d/'ledger.json'
        self.ctx=engine.BuildContext(ver={},selected=(),base_sha='0'*64)
    def tearDown(self):self.tmp.cleanup()

    def run_build(self,writes):
        with mock.patch.object(engine,'configure',lambda *a,**k:self.ctx), \
             mock.patch.object(engine.core,'patch',fake_engine_build(writes)):
            engine.build(self.src,self.out,'26.43.0','daily',self.ledger)

    def test_valid_result_is_published(self):
        self.run_build(lambda data:data)
        self.assertTrue(self.out.exists() and self.ledger.exists())

    def test_corrupted_result_rejected_before_publication(self):
        # engine.build must fail on the internally-run verify and publish nothing
        with self.assertRaises(ValueError):
            self.run_build(lambda data:data.replace(b'android-manifest-bytes',b'XXXXXXX-manifest-bytes'))
        self.assertFalse(self.out.exists());self.assertFalse(self.ledger.exists())
        self.assertFalse(list(self.d.glob('*.tmp')))

if __name__=='__main__':unittest.main()
