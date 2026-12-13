import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from inventory import run, delta, lock

class InventoryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.config = self.root / 'instance.json'
        self.config.write_text(json.dumps({'root': '.', 'extensions': ['.txt'],
            'state_dir': '.evidence', 'exclude_directory_names': ['_archive'],
            'manifest_glob': 'analysis/runs/*/manifest.json'}))
    def test_full_lifecycle(self):
        source = self.root / 'a.txt'; source.write_text('first')
        self.assertEqual(run(self.config)['change_counts'], {'baseline': 1})
        self.assertEqual(run(self.config)['hashes_reused'], 1)
        source.write_text('changed')
        self.assertEqual(run(self.config)['change_counts'], {'modified': 1})
        source.rename(self.root / 'renamed.txt')
        self.assertEqual(run(self.config)['change_counts'], {'moved_or_renamed': 1})
        (self.root / 'copy.txt').write_text('changed')
        self.assertEqual(run(self.config)['change_counts'], {'duplicate_location': 1})
        pending = json.loads((self.root / '.evidence/queue.json').read_text())
        self.assertEqual(len(pending), 1)
        (self.root / 'copy.txt').unlink()
        self.assertEqual(run(self.config)['change_counts'], {'missing_location': 1})
        (self.root / 'renamed.txt').unlink()
        self.assertEqual(run(self.config)['change_counts'], {'missing': 1})
    def test_new_content_and_completion(self):
        (self.root / 'old.txt').write_text('baseline'); run(self.config)
        source = self.root / 'new.txt'; source.write_text('new claim')
        self.assertEqual(run(self.config)['change_counts'], {'new': 1})
        sha = hashlib.sha256(source.read_bytes()).hexdigest()
        directory = self.root / 'analysis/runs/test'; (directory / 'notes').mkdir(parents=True)
        (directory / 'manifest.json').write_text(json.dumps({'documents': [{'id': sha[:16], 'sha256': sha}]}))
        (directory / 'notes' / (sha[:16] + '.md')).write_text('---\nstatus: processed_with_limits\n---\n')
        self.assertEqual(run(self.config)['processed_contents'], 1)
        self.assertEqual(len(json.loads((self.root / '.evidence/queue.json').read_text())), 1)
    def test_full_hash_and_archive(self):
        source = self.root / 'a.txt'; source.write_bytes(b'AAAA'); stat = source.stat()
        run(self.config)
        source.write_bytes(b'BBBB'); os.utime(source, ns=(stat.st_atime_ns, stat.st_mtime_ns))
        self.assertEqual(run(self.config)['change_counts'], {})
        self.assertEqual(run(self.config, True)['change_counts'], {'modified': 1})
        (self.root / '_archive').mkdir(); (self.root / '_archive/old.txt').write_text('hidden')
        self.assertEqual(run(self.config)['locations'], 1)
    def test_failed_collection_preserves_prior_and_baseline(self):
        (self.root / 'a.txt').write_text('baseline'); run(self.config)
        (self.root / 'b.txt').write_text('new')
        with patch('inventory.collect', return_value=({}, [{'error': 'failed collection'}], {})):
            self.assertEqual(run(self.config)['status'], 'partial')
        state = json.loads((self.root / '.evidence/state.json').read_text())
        self.assertIn('a.txt', state['files']); self.assertTrue(state['baseline_complete'])
        self.assertEqual(run(self.config)['change_counts'], {'new': 1})
        self.assertEqual(delta({'a': {'sha256':'x'}}, {}, False, False), [])
    def test_first_partial_baseline_and_local_collision(self):
        with patch('inventory.collect', return_value=({}, [{'error': 'offline'}], {})):
            run(self.config)
        (self.root / 'a.txt').write_text('older source'); run(self.config)
        q = json.loads((self.root / '.evidence/queue.json').read_text())
        self.assertEqual(q[0]['status'], 'historical_unreviewed')
        with lock(self.root / 'lock-test'):
            with self.assertRaises(FileExistsError):
                with lock(self.root / 'lock-test'): pass
    def test_scope_and_outside_state_rejected(self):
        run(self.config)
        data = json.loads(self.config.read_text()); data['extensions'].append('.pdf')
        self.config.write_text(json.dumps(data))
        with self.assertRaises(ValueError): run(self.config)
        data['state_dir'] = '..'; self.config.write_text(json.dumps(data))
        with self.assertRaises(ValueError): run(self.config)

if __name__ == '__main__': unittest.main()
