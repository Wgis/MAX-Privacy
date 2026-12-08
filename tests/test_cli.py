import pathlib, tempfile, unittest
from unittest import mock
from maxprivacy import cli

class SmokeInvocation(unittest.TestCase):
    def test_smoke_passes_disposable_emulator_flag(self):
        # android_smoke.py requires --disposable-emulator; the CLI must forward it
        captured={}
        def fake_run(args,**kw):
            captured['args']=args;return mock.Mock(returncode=0)
        with mock.patch('subprocess.run',fake_run):
            cli.main(['smoke','x.apk','--serial','emulator-5554','--out','o.json'])
        self.assertIn('--disposable-emulator',captured['args'])
        self.assertEqual(captured['args'][captured['args'].index('--serial')+1],'emulator-5554')

class ReleaseSigner(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.apk=pathlib.Path(self.tmp.name)/'signed.apk';self.apk.write_bytes(b'x')
        self.bt=pathlib.Path(self.tmp.name)/'bt';self.bt.mkdir()
        self.ver={'status':'reviewed','release_signer_sha256':'aa'*32}
    def tearDown(self):self.tmp.cleanup()

    def run_release(self,signers):
        argv=['release','--version','26.43.0','--signed',str(self.apk),'--build-tools',str(self.bt),'--confirm']
        with mock.patch.object(cli,'version',lambda v:self.ver), \
             mock.patch('maxprivacy.signing.check_alignment'), \
             mock.patch('maxprivacy.signing.signer_sha256',lambda bt,apk:signers):
            cli.main(argv)

    def test_exact_single_release_signer_required(self):
        self.run_release(['aa'*32])
        with self.assertRaises(ValueError):
            self.run_release(['bb'*32])
        with self.assertRaises(ValueError):
            self.run_release(['aa'*32,'bb'*32])  # multiple signers rejected
        # the upstream signer alone must not satisfy the release gate
        self.ver={'status':'reviewed'}
        with self.assertRaises(ValueError):
            self.run_release(['aa'*32])

if __name__=='__main__':unittest.main()
