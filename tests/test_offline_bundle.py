"""Exercise export packaging without network access, container pulls or real DBs."""
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tarfile
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


class OfflineBundleTest(unittest.TestCase):
    def test_self_contained_export_and_checksums(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            commands = base / 'bin'
            commands.mkdir()
            volume = base / 'volume'
            (volume / '6').mkdir(parents=True)
            (volume / '6/vulnerability.db').write_bytes(b'test grype db')
            vex = base / 'vex'
            (vex / 'index').mkdir(parents=True)
            with sqlite3.connect(vex / 'index/vex-index.db') as db:
                db.executescript("CREATE TABLE meta(key TEXT, value TEXT);"
                                 "INSERT INTO meta VALUES('complete','1');"
                                 "CREATE TABLE doc(id TEXT); INSERT INTO doc VALUES('CVE-TEST');")
            rpms = base / 'rpms'
            rpms.mkdir()
            (rpms / 'example.rpm').write_bytes(b'test rpm')
            podman = commands / 'podman'
            podman.write_text('''#!/usr/bin/env python3
import pathlib, sys
args = sys.argv[1:]
if args[:2] == ['image', 'exists']:
    assert args[2].startswith('registry.redhat.io/hi/')
elif args[0] == 'save':
    assert args[-1].startswith('registry.redhat.io/hi/')
    pathlib.Path(args[args.index('--output') + 1]).write_bytes(b'test image')
else:
    raise SystemExit('Unexpected podman invocation')
''')
            python = commands / 'bundle-python'
            python.write_text(f'''#!{sys.executable}
import os, pathlib, sys
args = sys.argv[1:]
if args[:3] == ['-m', 'pip', 'download']:
    assert '--only-binary=:all:' in args
    pathlib.Path(args[args.index('--dest') + 1], 'test.whl').write_bytes(b'test wheel')
else:
    os.execv({sys.executable!r}, [{sys.executable!r}] + args)
''')
            podman.chmod(0o755)
            python.chmod(0o755)
            output = base / 'bundle'
            env = dict(os.environ, PATH=f'{commands}:{os.environ["PATH"]}',
                       PYTHON_BIN=str(python), VEX_DATA_DIR=str(vex),
                       GRYPE_DB_SOURCE=str(volume), OS_RPM_DIR=str(rpms))
            result = subprocess.run(['bash', str(ROOT / 'scripts/offline-export.sh'), str(output)],
                                    env=env, capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            for name in ['offline-import-analysis.sh', 'offline-import-target.sh', 'OFFLINE.md',
                         'images/syft.oci.tar.sha256', 'rpms/example.rpm']:
                self.assertTrue((output / name).is_file(), name)
            check = subprocess.run(['sha256sum', '--check', 'SHA256SUMS'], cwd=output,
                                   capture_output=True, text=True)
            self.assertEqual(check.returncode, 0, check.stderr)
            manifest = json.loads((output / 'manifest.json').read_text())
            self.assertEqual(manifest['vex_scope'], 'full_archive')
            self.assertEqual(manifest['vex_cached_documents'], 1)
            self.assertIn('python_version', manifest)
            self.assertIn('architecture', manifest)
            with tarfile.open(output / 'app.tar.gz') as archive:
                names = archive.getnames()
                self.assertIn('.env.example', names)
                self.assertIn('docs/ARCHITECTURE.md', names)
                self.assertNotIn('.git', names)
                self.assertNotIn('.venv', names)
            # Reusing a directory must not mix two different bundle generations.
            again = subprocess.run(['bash', str(ROOT / 'scripts/offline-export.sh'), str(output)],
                                   env=env, capture_output=True, text=True)
            self.assertNotEqual(again.returncode, 0)
            self.assertIn('empty bundle directory', again.stderr)
