import hashlib, pathlib, sys, tempfile, unittest
from unittest import mock
from engine import ROOT, version
from scripts import check_source, download_source

def sha(data):return hashlib.sha256(data).hexdigest()

class FakeRunner:
    """subprocess.run replacement: curl invocations write payload and return
    exit_codes in order; apksigner invocations emulate verification."""
    def __init__(self,payload,exit_codes,signer_ok=True,verify_ok=True,fail_first_verify=0,signer_hex=None):
        self.payload=payload;self.exit_codes=list(exit_codes)
        self.signer_ok=signer_ok;self.verify_ok=verify_ok
        self.fail_first_verify=fail_first_verify
        self.signer_hex=signer_hex or version('26.43.0')['signer_sha256']
        self.curl_calls=0;self.verify_calls=0
    def __call__(self,args,**kw):
        exe=pathlib.Path(args[0]).name
        if exe.startswith('apksigner'):
            self.verify_calls+=1
            if not self.verify_ok or self.verify_calls<=self.fail_first_verify:
                return mock.Mock(returncode=1,stdout='',stderr='truncated zip')
            certs=self.signer_hex if self.signer_ok else '00'*32
            return mock.Mock(returncode=0,stdout=f'Signer #1 certificate SHA-256 digest: {certs}\n',stderr='')
        # curl
        self.curl_calls+=1
        out=pathlib.Path(args[-1]);code=self.exit_codes.pop(0)
        out.parent.mkdir(parents=True,exist_ok=True)
        data=self.payload if code==0 else self.payload[:len(self.payload)//2]
        out.write_bytes(data)
        # header dump: strong ETag so the resume policy is exercised
        pathlib.Path(args[args.index('-D')+1]).write_text('HTTP/1.1 200 OK\r\nETag: "strong-etag-1"\r\n',encoding='ascii')
        return mock.Mock(returncode=code)

class DownloadSource(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.dir=pathlib.Path(self.tmp.name)
        self.payload=b'PK\x03\x04 fake apk payload'*64
        self.out=self.dir/'original.apk'
        self._pause=mock.patch.object(download_source,'RETRY_PAUSE',0);self._pause.start();self.addCleanup(self._pause.stop)
    def tearDown(self):self.tmp.cleanup()

    def run_download(self,expected,runner,apksigner=None,**kw):
        with mock.patch.object(download_source.subprocess,'run',runner):
            return download_source.download('https://example.invalid/MAX.apk',self.out,expected,apksigner,kw.pop('allow_new',False),kw.pop('reference',None),**kw)

    def test_success_publishes_verified_output_and_removes_temp(self):
        r=FakeRunner(self.payload,[0],fail_first_verify=0)
        got=self.run_download(sha(self.payload),r,apksigner=None)
        self.assertEqual(got,sha(self.payload))
        self.assertEqual(self.out.read_bytes(),self.payload)
        self.assertFalse(list(self.dir.glob('*.part*')))

    def test_transport_error_retried_then_success(self):
        r=FakeRunner(self.payload,[18,0])
        got=self.run_download(sha(self.payload),r,apksigner=None)
        self.assertEqual(got,sha(self.payload));self.assertEqual(r.curl_calls,2)

    def test_timeout_is_retryable_then_fails(self):
        r=FakeRunner(self.payload,[28]*5)
        with self.assertRaises(SystemExit) as cm:
            self.run_download(sha(self.payload),r,apksigner=None)
        self.assertIn('attempt timeout',str(cm.exception));self.assertFalse(self.out.exists())
        self.assertFalse(list(self.dir.glob('*.part*')))

    def test_exhausted_retries_leave_no_output(self):
        r=FakeRunner(self.payload,[18]*5)
        with self.assertRaises(SystemExit):
            self.run_download(sha(self.payload),r,apksigner=None)
        self.assertFalse(self.out.exists());self.assertFalse(list(self.dir.glob('*.part*')))

    def test_truncated_transfer_detected_via_apksigner_and_retried(self):
        # exit 0 but the transfer is corrupt: apksigner rejects it, next attempt succeeds
        r=FakeRunner(self.payload,[0,0],fail_first_verify=1,signer_hex='11'*32)
        fake_version=lambda v:{'apk_sha256':sha(self.payload),'signer_sha256':'11'*32}
        with mock.patch.object(check_source,'version',fake_version):
            got=self.run_download(sha(self.payload),r,apksigner='apksigner',reference='26.43.0')
        self.assertEqual(got,sha(self.payload));self.assertTrue(self.out.exists())
        self.assertEqual(r.verify_calls,2)

    def test_changed_upstream_strict_mode_stops(self):
        # complete, correctly signed APK with a different hash: strict hard stop, no retry
        r=FakeRunner(self.payload,[0])
        with self.assertRaises(check_source.UnapprovedSource):
            self.run_download('ab'*32,r,apksigner='apksigner',reference='26.43.0')
        self.assertEqual(r.curl_calls,1)  # no retry on changed upstream
        self.assertFalse(self.out.exists());self.assertFalse(list(self.dir.glob('*.part*')))

    def test_changed_upstream_allow_new_accepts_verified_apk(self):
        r=FakeRunner(self.payload,[0])
        got=self.run_download('ab'*32,r,apksigner='apksigner',reference='26.43.0',allow_new=True)
        self.assertEqual(got,sha(self.payload));self.assertTrue(self.out.exists())

    def test_wrong_signer_never_accepted(self):
        r=FakeRunner(self.payload,[0],signer_ok=False)
        with self.assertRaises(check_source.VerificationError):
            self.run_download(sha(self.payload),r,apksigner='apksigner',reference='26.43.0',allow_new=True)
        self.assertFalse(self.out.exists())

    def test_existing_output_rejected(self):
        self.out.write_bytes(b'x')
        with self.assertRaises(ValueError):
            self.run_download(sha(self.payload),FakeRunner(self.payload,[0]),apksigner=None)

class CheckSourceCLI(unittest.TestCase):
    def test_verify_apk_returns_hash_and_cli_prints_once(self):
        import os, stat, subprocess as sp
        with tempfile.TemporaryDirectory() as d:
            apk=pathlib.Path(d)/'a.apk';apk.write_bytes(b'apk')
            certs=version('26.43.0')['signer_sha256']
            if os.name=='nt':
                signer=pathlib.Path(d)/'fake-apksigner.cmd'
                signer.write_text('@echo off\r\necho Signer #1 certificate SHA-256 digest: '+certs+'\r\n',encoding='ascii')
            else:
                signer=pathlib.Path(d)/'fake-apksigner'
                signer.write_text('#!/bin/sh\necho "Signer #1 certificate SHA-256 digest: '+certs+'"\n',encoding='ascii')
                signer.chmod(signer.stat().st_mode|stat.S_IEXEC|stat.S_IXGRP|stat.S_IXOTH)
            env={**os.environ,'PATH':str(d)+os.pathsep+os.environ['PATH']}
            with mock.patch.object(check_source.subprocess,'run') as m:
                m.side_effect=lambda args,**kw: mock.Mock(returncode=0,
                    stdout=f"Signer #1 certificate SHA-256 digest: {version('26.43.0')['signer_sha256']}\n",stderr='')
                h=check_source.verify_apk(apk,'26.43.0',str(signer),allow_new=True)
            self.assertEqual(h,sha(b'apk'))
            p=sp.run([sys.executable,str(ROOT/'scripts'/'check_source.py'),str(apk),
                      '--reference','26.43.0','--apksigner',str(signer),'--allow-new'],
                     capture_output=True,text=True,env=env)
            self.assertEqual(p.returncode,0,p.stderr)
            self.assertEqual(p.stdout.strip(),sha(b'apk'))
            self.assertEqual(p.stdout.count('\n'),1)

if __name__=='__main__':unittest.main()
