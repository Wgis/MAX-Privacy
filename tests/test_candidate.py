import unittest
from engine import catalog, version
from test_r6 import SyntheticDex
from scripts.bytecode_audit import check_method

class Candidate(unittest.TestCase):
    def test_quarantined_dps(self):
        v=version('26.43.0'); self.assertNotIn('dps.report_dispatch',catalog())
        for profile in v['profiles'].values():self.assertNotIn('dps.report_dispatch',profile)
        self.assertTrue({'dps.account_init','dps.provider_init'}<=set(v['profiles']['daily']))
    def test_scoped_targets(self):
        v=version('26.43.0'); c=catalog()
        for rid,m in [('heap.manual_export',['Ly79;','d','(Lm76;)V']),('cct.self_metrics_branch',['Lotb;','p','(Lzt0;I)V'])]:
            self.assertEqual(v['bindings'][rid]['method'],m);self.assertEqual(c[rid]['status'],'experimental');self.assertIn(rid,v['profiles']['research']);self.assertNotIn(rid,v['profiles']['daily'])
        self.assertNotIn(('Lk18;','v'),{tuple(x['method'][:2]) for x in v['bindings'].values()})
    def test_existing_edge(self):
        d=SyntheticDex([0x0038,3,0x0000,0x000e],[3]);p,old,new=d.stub(d.method,'force-existing-if-eqz',{'branch_unit':0,'target_unit':3});self.assertEqual(new,bytes.fromhex('29000300'));d.d=d.d[:p]+new+d.d[p+len(old):];self.assertEqual(check_method(d,d.method),[])
    def test_changed_branch_fails(self):
        d=SyntheticDex([0x0039,3,0x0000,0x000e],[3]);self.assertRaises(ValueError,d.stub,d.method,'force-existing-if-eqz',{'branch_unit':0,'target_unit':3})
    def test_new_target_fails(self):
        d=SyntheticDex([0x0038,3,0x0000,0x0000,0x000e],[3]);self.assertRaises(ValueError,d.stub,d.method,'force-existing-if-eqz',{'branch_unit':0,'target_unit':4})
    def test_invalid_boundary_fails(self):
        d=SyntheticDex([0x0038,3,0x0000,0x000e],[3]);self.assertRaises(ValueError,d.stub,d.method,'force-existing-if-eqz',{'branch_unit':1,'target_unit':3})

class Lab(unittest.TestCase):
    def test_missing_tools(self):
        import tempfile,pathlib
        from scripts.lab_prepare import executable
        with tempfile.TemporaryDirectory() as d:self.assertRaises(ValueError,executable,pathlib.Path(d),'apksigner')
    def test_ci_research_not_released(self):
        from pathlib import Path
        from engine import ROOT
        s=(ROOT/'.github/workflows/build.yml').read_text()
        # release job is gated on mode==release AND profile==daily (research never releases)
        self.assertIn("needs.prepare.outputs.mode == 'release' && needs.prepare.outputs.profile == 'daily'",s)
        self.assertIn('--profile "$PROFILE"',s)
        m=(ROOT/'.github/workflows/build.yml').read_text()
        self.assertIn("options: [fast, verified, release]",m)
