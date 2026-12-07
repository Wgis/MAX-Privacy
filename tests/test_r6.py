import datetime, hashlib, pathlib, struct, tempfile, unittest
from unittest.mock import patch as mock
import patch as core
from scripts.bytecode_audit import check_method
from scripts.android_smoke import crash_count, require_clean
from scripts import release_gate as gate

class SyntheticDex(core.Dex):
    def __init__(self,words,targets=()):
        self.d=struct.pack('<4H2I',2,1,1,0,0,len(words))+struct.pack('<'+'H'*len(words),*words)
        self.method=('LX;','x','()V');self.code={self.method:(0,1)};self._targets=set(targets)
    def targets(self,o):return self._targets

class Bytecode(unittest.TestCase):
    def test_invoke_result_pair_replaced(self):
        # invoke-virtual {v0}, method@0; move-result-object v0; return-void
        d=SyntheticDex([0x106e,0,0,0x000c,0x000e]);p,old,new=d.stub(d.method,'void')
        self.assertEqual(len(old),8);self.assertEqual(new,b'\x0e\0'+b'\0'*6)
        d.d=d.d[:p]+new+d.d[p+len(old):];self.assertEqual(check_method(d,d.method),[])
    def test_orphan_detected(self):
        d=SyntheticDex([0x000e,0,0,0x000c,0x000e]);self.assertEqual(check_method(d,d.method)[0]['issue'],'orphan_move_result')
    def test_expanded_prefix_rejects_target(self):
        d=SyntheticDex([0x106e,0,0,0x000c,0x000e],[3]);self.assertRaises(ValueError,d.stub,d.method,'void')
    def test_invalid_boundary(self):
        d=SyntheticDex([0x001a,0,0x000e],[1]);self.assertEqual(check_method(d,d.method)[0]['issue'],'target_not_instruction_boundary')
    def test_array_result_kind(self):
        d=SyntheticDex([0x0024,0,0,0x000a,0x000e]);self.assertEqual(check_method(d,d.method)[0]['issue'],'wrong_array_result_type')

class Smoke(unittest.TestCase):
    def test_filter(self):
        self.assertEqual(crash_count('Process: ru.oneme.app, PID: 1\nProcess: ru.oneme.app:push, PID: 2\nProcess: ru.oneme.application, PID: 3'),2)
    def test_no_physical(self):
        with self.assertRaises(ValueError):require_clean('RF8ABC123')

class Gate(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.base=pathlib.Path(self.tmp.name)
        self.source=self.base/'source.apk';self.candidate=self.base/'candidate.apk';self.source.write_bytes(b'original');self.candidate.write_bytes(b'candidate')
        self.evidence=self.base/'evidence';self.evidence.mkdir();(self.evidence/'observation.txt').write_text('Synthetic fixture, not runtime evidence')
        self.patcher=mock.object(gate,'version',return_value={'apk_sha256':gate.digest(self.source)});self.patcher.start();self.addCleanup(self.patcher.stop)
        self.report=gate.template(self.source,self.candidate,'1.2.3')
    def good(self):
        self.report.update(reviewer='test fixture',reviewed_at='2025-01-01T00:00:00+00:00')
        for k in gate.REQUIRED:self.report['checks'][k]={'status':'pass','evidence':[{'file':'observation.txt','sha256':gate.digest(self.evidence/'observation.txt')}]}
    def verify(self):return gate.validate(self.report,self.source,self.candidate,'1.2.3',self.evidence)
    def test_pending_rejected(self):
        self.good();self.report['checks']['auth']['status']='pending';self.assertRaises(ValueError,self.verify)
    def test_complete(self):
        self.good();self.assertEqual(self.verify()['checks'],len(gate.REQUIRED))
    def test_changed_apk(self):
        self.good();self.candidate.write_bytes(b'tampered');self.assertRaises(ValueError,self.verify)
    def test_missing_check(self):
        self.good();del self.report['checks']['auth'];self.assertRaises(ValueError,self.verify)
    def test_tampered_evidence(self):
        self.good();(self.evidence/'observation.txt').write_text('changed');self.assertRaises(ValueError,self.verify)
    def test_traversal(self):
        self.good();self.report['checks']['auth']['evidence'][0]['file']='../source.apk';self.assertRaises(ValueError,self.verify)
    def test_symlink(self):
        self.good();(self.evidence/'linked.txt').symlink_to(self.source);self.report['checks']['auth']['evidence'][0]={'file':'linked.txt','sha256':gate.digest(self.source)};self.assertRaises(ValueError,self.verify)

class Network(unittest.TestCase):
    def test_compare(self):
        from scripts.network_compare import compare
        with tempfile.TemporaryDirectory() as t:
            a,b=(pathlib.Path(t)/n for n in ('a.tsv','b.tsv'))
            a.write_text('tracker-api.vk-analytics.ru\t\n\tapi2.oneme.ru\n')
            b.write_text('\tapi2.oneme.ru\nnew.example\t\n')
            r=compare(a,b);self.assertEqual(r['known_diagnostic_hosts']['tracker-api.vk-analytics.ru']['candidate_observations'],0);self.assertEqual(r['new_hostnames'],['new.example'])
    def test_bad_input(self):
        from scripts.network_compare import compare
        with tempfile.TemporaryDirectory() as t:
            a,b=(pathlib.Path(t)/n for n in ('a.tsv','b.tsv'));a.write_text('bad\n');b.write_text('example.org\t\n');self.assertRaises(ValueError,compare,a,b)
