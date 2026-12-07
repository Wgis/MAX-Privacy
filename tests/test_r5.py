import pathlib, tempfile, unittest, zipfile, struct
from scripts.residual_audit import entry_status
from scripts.verify_signed_content import compare
class Stub:
    def __init__(self,ops,tries=()):
        self.size=len(ops)
        self.d=struct.pack('<8H',1,0,0,len(tries),0,0,len(ops),0)+struct.pack('<'+'H'*len(ops),*ops)+b'\0\0'*(len(ops)%2)+b''.join(struct.pack('<IHH',t,l,0) for t,l in tries)
        self.code={'m':(0,0)}
    def insns(self,o):
        import patch
        p=16
        while p<16+2*self.size:
            w=patch.width(self.d,p);yield p,w;p+=2*w
class EntryTests(unittest.TestCase):
    def test_return(self):
        self.assertEqual(entry_status(Stub([0x0012,0x000f,0x006e]),'m')['status'],'entry_returns')
    def test_branch(self):
        self.assertEqual(entry_status(Stub([0x0128,0x000e]),'m')['status'],'unresolved')
    def test_protected(self):
        self.assertEqual(entry_status(Stub([0x001a,0,0x0011],[(0,2)]),'m')['status'],'exception_path_unresolved')
    def test_try_after_return(self):
        self.assertEqual(entry_status(Stub([0x001a,0,0x0011,0x000e],[(3,1)]),'m')['status'],'entry_returns')
    def test_unprotected_string(self):
        self.assertEqual(entry_status(Stub([0x001a,0,0x0011]),'m')['status'],'entry_returns')
class PayloadTests(unittest.TestCase):
    def test_payload_and_signature(self):
        with tempfile.TemporaryDirectory() as t:
            a,b=[pathlib.Path(t)/x for x in ('a.apk','b.apk')]
            with zipfile.ZipFile(a,'w') as z:z.writestr('classes.dex',b'abc')
            with zipfile.ZipFile(b,'w') as z:z.writestr('classes.dex',b'abc');z.writestr('META-INF/CERT.RSA',b'sig')
            self.assertEqual(compare(a,b),1)
            with zipfile.ZipFile(b,'w') as z:z.writestr('classes.dex',b'xyz')
            with self.assertRaisesRegex(ValueError,'payload changed'):compare(a,b)
    def test_compression(self):
        with tempfile.TemporaryDirectory() as t:
            a,b=[pathlib.Path(t)/x for x in ('a.apk','b.apk')]
            for p,c in ((a,zipfile.ZIP_STORED),(b,zipfile.ZIP_DEFLATED)):
                with zipfile.ZipFile(p,'w',compression=c) as z:z.writestr('classes.dex',b'abc')
            with self.assertRaisesRegex(ValueError,'compression changed'):compare(a,b)
    def test_extra_member(self):
        with tempfile.TemporaryDirectory() as t:
            a,b=[pathlib.Path(t)/x for x in ('a.apk','b.apk')]
            with zipfile.ZipFile(a,'w') as z:z.writestr('classes.dex',b'abc')
            with zipfile.ZipFile(b,'w') as z:z.writestr('classes.dex',b'abc');z.writestr('classes2.dex',b'bad')
            with self.assertRaisesRegex(ValueError,'payload member mismatch'):compare(a,b)
