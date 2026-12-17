"""Independent class storage and generated dispatch edits on one assembly owner."""
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import unittest
from unittest.mock import patch


spec = spec_from_file_location('storage_merge', Path(__file__).resolve().parents[1] /
                               'scripts/original-dispatch-storage-merge.py')
M = module_from_spec(spec)
spec.loader.exec_module(M)


class DispatchMerge(unittest.TestCase):
    def setUp(self):
        self.base = 'map\nroot\nctor\nEND\n'
        self.generated = 'new extern\nmap\nmore rows\nroot\nctor\nnew receiver\nEND\n'
        self.intermediate = 'MAP\nROOT\nctor\nstorage\nEND\n'
        self.original = 'import\nMAP\nROOT\nCTOR\nstorage\nrecord\nEND\n'
        self.cells = [dict(label='original-initialization-map-batch', offset=0, before='map\n', after='MAP\n'),
                      dict(label='source-root-tail-and-counter', offset=4, before='root\n', after='ROOT\n'),
                      dict(label='real-original-Class-and-static-storage', offset=self.base.index('END'),
                           before='END\n', after='storage\nEND\n')]
        self.sites = [dict(label='Original constructor directory prefix', at=9, before='ctor\n', after='CTOR\n'),
                      dict(label='Newly selected original CINV records', at=self.intermediate.index('END'),
                           before='', after='record\n'),
                      dict(label='Original constructor dependency imports', at=0, before='', after='import\n')]
        self.storage = dict(verified=True, complete_source_inverse=True, edits=self.cells)
        self.ctors = dict(verified=True, appended_generated_constructor_directory_preserved=True,
                          external_prefix='', edits=self.sites, old_Source_sha256=M.digest(self.intermediate),
                          new_Source_sha256=M.digest(self.original))

    def compose(self):
        return M.compose(self.base, self.original, self.generated, self.storage, self.ctors)

    def test_exact_composition_and_inverse(self):
        text, proof = self.compose()
        self.assertEqual(text, 'import\nnew extern\nMAP\nmore rows\nROOT\nCTOR\nnew receiver\nstorage\nrecord\nEND\n')
        self.assertEqual(M.restore(text, proof), self.generated)
        self.assertEqual(self.cells[0]['offset'], 0)
        self.assertEqual(self.sites[0]['at'], 9)

    def test_ambiguous_or_changed_generated_source(self):
        initial = self.generated
        for change in [initial + 'map\n', initial.replace('root', 'lost'),
                       initial.replace('ctor', 'new'), initial.replace('END', 'end'), self.base]:
            with self.subTest(change=change):
                self.generated = change
                self.assertRaises(ValueError, self.compose)

    def test_reject_different_stage_or_scope(self):
        for row, change in [(self.cells[1], dict(offset=6)), (self.cells[0], dict(after='OTHER')),
                            (self.ctors, dict(external_prefix='extra')), (self.ctors, dict(verified=False)),
                            (self.storage, dict(complete_source_inverse=False)),
                            (self.sites[2], dict(label='unknown')), (self.sites[1], dict(after='x')),
                            (self.ctors, dict(old_Source_sha256='f' * 64))]:
            with self.subTest(change=change), patch.dict(row, change):
                self.assertRaises(ValueError, self.compose)

    def test_detect_damage_to_combined_file_and_inverse(self):
        text, proof = self.compose()
        self.assertRaises(ValueError, M.restore, text.replace('new receiver', 'lost'), proof)
        for row, change in [(proof['constructors'][0], dict(at=0)), (proof['storage'][0], dict(before='x'))]:
            with self.subTest(change=change), patch.dict(row, change):
                self.assertRaises(ValueError, M.restore, text, proof)
