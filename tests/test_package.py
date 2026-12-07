import unittest
class Package(unittest.TestCase):
    def test_import_and_delegation(self):
        # every package module must import cleanly; delegation must not fork implementations
        import engine
        from maxprivacy import cli, config, catalog, dex, apk, patcher, verify, branding, cache, pipeline, signing
        from maxprivacy.config import version, digest
        from maxprivacy.catalog import catalog as mc
        import engine as e
        self.assertEqual(set(mc().keys()),set(e.catalog().keys()))
        self.assertEqual(version('26.43.0'),e.version('26.43.0'))
    def test_cli_parser(self):
        from maxprivacy.cli import main
        for argv in (['build','--help'],['verify','--help'],['inspect','--help'],['smoke','--help'],['release','--help']):
            try:
                main(argv)  # argparse exits 0 on --help
            except SystemExit as e:
                self.assertEqual(e.code,0)
    def test_release_guards(self):
        from maxprivacy.cli import main
        for argv in (['release','--version','26.43.0','--profile','research','--mode','release','--confirm'],
                     ['release','--version','26.43.0','--profile','daily','--mode','fast'],
                     ['release','--version','26.43.0','--profile','daily','--mode','release']):
            with self.assertRaises((SystemExit,ValueError)):
                main(argv)
if __name__=='__main__':unittest.main()
