"""Release manifest gate: every RELEASE-SHA256SUMS entry must match the staged
file, and a tampered file must fail verification (so the draft step is never
reached). Mirrors the build.yml release job commands:
  (cd dist && sha256sum MAX-Privacy-26.43.0.apk ... > RELEASE-SHA256SUMS)
  (cd dist && sha256sum -c RELEASE-SHA256SUMS)
"""
import hashlib, pathlib, tempfile, unittest

FILES=('MAX-Privacy-26.43.0.apk','ledger.json','signature.txt','residual.json',
       'smoke-summary.json','bytecode.json','spoof.json','spoof-report.json','rebrand-report.json')

def sha(p):
    with open(p,'rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()

def build_manifest(dist):
    entries=[(f,sha(dist/f)) for f in FILES]
    (dist/'RELEASE-SHA256SUMS').write_text(''.join(f'{h}  {f}\n' for f,h in entries),encoding='utf-8')

def verify_manifest(dist):
    """Emulates `sha256sum -c RELEASE-SHA256SUMS`; raises on any mismatch/missing file."""
    for line in (dist/'RELEASE-SHA256SUMS').read_text(encoding='utf-8').splitlines():
        h,name=line.split('  ',1)
        if not (dist/name).exists() or sha(dist/name)!=h:
            raise ValueError(f'checksum mismatch: {name}')

class ReleaseManifest(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.dist=pathlib.Path(self.tmp.name)
        for i,f in enumerate(FILES):(self.dist/f).write_bytes(bytes([i])*32)
    def tearDown(self):self.tmp.cleanup()

    def test_every_entry_matches_staged_files(self):
        build_manifest(self.dist)
        verify_manifest(self.dist)  # must not raise
        listed={l.split('  ',1)[1] for l in (self.dist/'RELEASE-SHA256SUMS').read_text(encoding='utf-8').splitlines()}
        self.assertEqual(listed,set(FILES))

    def test_manifest_names_match_release_asset_names(self):
        # same names in manifest and in the gh release create asset list
        assets=('MAX-Privacy-26.43.0.apk','ledger.json','signature.txt','residual.json','smoke-summary.json',
                'bytecode.json','spoof.json','spoof-report.json','rebrand-report.json','RELEASE-SHA256SUMS')
        build_manifest(self.dist)
        listed={l.split('  ',1)[1] for l in (self.dist/'RELEASE-SHA256SUMS').read_text(encoding='utf-8').splitlines()}
        for a in assets[:-1]:self.assertIn(a,listed)

    def test_tampered_file_fails_verification(self):
        build_manifest(self.dist)
        with open(self.dist/'MAX-Privacy-26.43.0.apk','ab') as f:f.write(b'tampered')
        self.assertRaises(ValueError,verify_manifest,self.dist)

    def test_missing_file_fails_verification(self):
        build_manifest(self.dist)
        (self.dist/'bytecode.json').unlink()
        self.assertRaises(ValueError,verify_manifest,self.dist)

CANDIDATE_FILES=('unsigned.apk','ledger.json','residual.json','bytecode.json',
                 'spoof.json','spoof-report.json','rebrand-report.json')

def build_candidate_manifest(dist):
    entries=[(f,sha(dist/f)) for f in CANDIDATE_FILES]
    (dist/'SHA256SUMS').write_text(''.join(f'{h}  {f}\n' for f,h in entries),encoding='utf-8')

def candidate_manifest_sha(dist):
    return sha(dist/'SHA256SUMS')

def verify_candidate(dist,expected_manifest):
    """Mirrors the smoke/reproduce/release gates: manifest hash must equal the
    build job output, then every entry must match its staged file."""
    if not (dist/'SHA256SUMS').exists() or candidate_manifest_sha(dist)!=expected_manifest:
        raise ValueError('manifest hash mismatch')
    verify_manifest_like(dist)

def verify_manifest_like(dist):
    for line in (dist/'SHA256SUMS').read_text(encoding='utf-8').splitlines():
        h,name=line.split('  ',1)
        if not (dist/name).exists() or sha(dist/name)!=h:
            raise ValueError(f'checksum mismatch: {name}')

class CandidateManifest(unittest.TestCase):
    """A change to the APK, any report, or the manifest itself must fail the gate."""
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.dist=pathlib.Path(self.tmp.name)
        for i,f in enumerate(CANDIDATE_FILES):(self.dist/f).write_bytes(bytes([i])*64)
        build_candidate_manifest(self.dist)
        self.expected=candidate_manifest_sha(self.dist)
    def tearDown(self):self.tmp.cleanup()

    def test_untouched_candidate_passes(self):
        verify_candidate(self.dist,self.expected)

    def test_changed_apk_fails(self):
        with open(self.dist/'unsigned.apk','ab') as f:f.write(b'x')
        self.assertRaises(ValueError,verify_candidate,self.dist,self.expected)

    def test_changed_report_fails(self):
        (self.dist/'bytecode.json').write_bytes(b'{"tampered":true}')
        self.assertRaises(ValueError,verify_candidate,self.dist,self.expected)

    def test_changed_manifest_fails(self):
        with open(self.dist/'SHA256SUMS','a',encoding='utf-8') as f:f.write('deadbeef  extra.bin\n')
        self.assertRaises(ValueError,verify_candidate,self.dist,self.expected)

    def test_missing_manifest_fails(self):
        (self.dist/'SHA256SUMS').unlink()
        self.assertRaises(ValueError,verify_candidate,self.dist,self.expected)

    def test_wrong_expected_hash_fails(self):
        self.assertRaises(ValueError,verify_candidate,self.dist,'ab'*32)

if __name__=='__main__':unittest.main()
