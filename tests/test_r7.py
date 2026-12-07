import tempfile,pathlib,unittest,zipfile
from scripts import smoke_evidence as smoke
from scripts.network_compare import compare as network_compare
from engine import digest,write,read

class Evidence(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory();self.addCleanup(t.cleanup);self.base=pathlib.Path(t.name)
        self.source=self.base/'source.apk'; self.source.write_bytes(b'original')
        self.unsigned=self.base/'unsigned.apk';self.signed=self.base/'signed.apk'
        for p in (self.unsigned,self.signed):
            with zipfile.ZipFile(p,'w') as z:z.writestr('classes.dex',b'synthetic test fixture')
        with zipfile.ZipFile(self.signed,'a') as z:z.writestr('META-INF/CERT.SF',b'synthetic signature')
        for api in smoke.APIS:
            d=self.base/f'smoke-api-{api}';d.mkdir()
            for name,apk in [('original',self.source),('candidate',self.signed)]:
                write(d/f'{name}.json',{'sha256':digest(apk),'sdk':str(api),'abi':'x86_64','package':'ru.oneme.app','status':'pass','checks':{k:True for k in smoke.CHECKS}})
            write(d/'binding.json',smoke.collect(self.source,self.unsigned,self.signed,api,d/'original.json',d/'candidate.json'))
    def verify(self):return smoke.verify(self.source,self.unsigned,self.base)
    def test_complete(self):self.assertEqual(self.verify()['status'],'smoke_consistency_pass')
    def test_missing_api(self):
        (self.base/'smoke-api-36'/'binding.json').unlink();self.assertRaises(FileNotFoundError,self.verify)
    def test_changed_unsigned(self):
        self.unsigned.write_bytes(b'changed');self.assertRaises(ValueError,self.verify)
    def test_changed_report(self):
        p=self.base/'smoke-api-35'/'candidate.json';r=read(p);r['status']='fail';write(p,r);self.assertRaises(ValueError,self.verify)
    def test_failed_check(self):
        r=read(self.base/'smoke-api-35'/'candidate.json');r['checks']['compile_verify']=False;self.assertRaises(ValueError,smoke.check_report,r,digest(self.signed),35)
    def test_wrong_sdk(self):
        r=read(self.base/'smoke-api-35'/'candidate.json');self.assertRaises(ValueError,smoke.check_report,r,digest(self.signed),36)
    def test_wrong_abi(self):
        r=read(self.base/'smoke-api-35'/'candidate.json');r['abi']='arm64-v8a';self.assertRaises(ValueError,smoke.check_report,r,digest(self.signed),35)
    def test_missing_check(self):
        r=read(self.base/'smoke-api-35'/'candidate.json');del r['checks']['cleanup'];self.assertRaises(ValueError,smoke.check_report,r,digest(self.signed),35)
    def test_changed_payload(self):
        with zipfile.ZipFile(self.signed,'a') as z:z.writestr('extra',b'changed')
        d=self.base/'smoke-api-35';self.assertRaises(ValueError,smoke.collect,self.source,self.unsigned,self.signed,35,d/'original.json',d/'candidate.json')
    def test_empty_metadata(self):
        a=self.base/'a.tsv';b=self.base/'b.tsv';a.write_text('\t\n');b.write_text('example.org\t\n');self.assertRaises(ValueError,network_compare,a,b)

class Signature(unittest.TestCase):
    def test_exact_signer(self):
        from scripts.verify_release import verify_signer
        from unittest.mock import patch
        from subprocess import CompletedProcess
        expected='a'*64
        with patch('scripts.verify_release.subprocess.run',return_value=CompletedProcess([],0,'Signer #1 certificate SHA-256 digest: '+expected+'\n','')):
            self.assertEqual(verify_signer('fake.apk','apksigner',expected),expected)
            self.assertRaises(ValueError,verify_signer,'fake.apk','apksigner','b'*64)
    def test_multiple_signers_rejected(self):
        from scripts.verify_release import verify_signer
        from unittest.mock import patch
        from subprocess import CompletedProcess
        expected='a'*64
        with patch('scripts.verify_release.subprocess.run',return_value=CompletedProcess([],0,'Signer #1 certificate SHA-256 digest: '+expected+'\nSigner #2 certificate SHA-256 digest: '+expected+'\n','')):
            self.assertRaises(ValueError,verify_signer,'fake.apk','apksigner',expected)
