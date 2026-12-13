"""An earlier COFF pair can only be reused for the same verified source and owner."""
from copy import deepcopy
import hashlib
import importlib.util
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

path = Path(__file__).resolve().parents[1] / 'scripts' / 'paired-assembly-reuse.py'
spec = importlib.util.spec_from_file_location('reuse_pair_test', path)
M = importlib.util.module_from_spec(spec)
spec.loader.exec_module(M)


class Reuse(unittest.TestCase):
    def put(self, name, data):
        p = self.root / name
        p.write_bytes(data)
        return dict(path=str(p), digest=dict(size=len(data), sha256=hashlib.sha256(data).hexdigest()))

    def checked(self, ref):
        p = Path(ref['path'])
        if hashlib.sha256(p.read_bytes()).hexdigest() != ref['digest']['sha256']:
            raise ValueError('Modified input')
        return p

    def setUp(self):
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.owner = dict(role='table', object=self.put('old.obj', b'old object'),
                          assembly=self.put('old.asm', b'old assembly'))
        self.plan = dict(role='table', original_assembly=self.owner['assembly'],
                         replaced_object=self.owner['object'], assembly=self.put('current.asm', b'new'))
        self.unit = dict(role='table', original_assembly=self.owner['assembly'], previous=self.owner['object'],
                         assembly=self.put('a.asm', b'new'), canonical_assembly=self.put('b.asm', b'new'),
                         object=self.put('a.obj', b'machine'), canonical_object=self.put('b.obj', b'machine'),
                         complete_COFF_equal=True)

    def find(self, *units):
        return M.find_pair(self.plan, self.owner, units or [self.unit], self.checked)

    def test_reference_preserved(self):
        self.assertIs(self.find(), self.unit)

    def test_different_owner_or_generated_source_requires_reassembly(self):
        self.assertIsNone(self.find(dict(self.unit, previous=self.plan['assembly'])))
        self.assertIsNone(self.find(dict(self.unit, role='another')))
        self.plan['assembly'] = self.put('changed.asm', b'NEW')
        self.assertIsNone(self.find())

    def test_stale_plan(self):
        self.plan['original_assembly'] = self.plan['assembly']
        with self.assertRaises(ValueError):
            self.find()

    def test_changed_file(self):
        Path(self.unit['canonical_object']['path']).write_bytes(b'changed')
        with self.assertRaises(ValueError):
            self.find()

    def test_mismatched_canonical_source(self):
        self.unit['canonical_assembly'] = self.put('bad.asm', b'bad')
        with self.assertRaises(ValueError):
            self.find()

    def test_duplicate_pair(self):
        with self.assertRaises(ValueError):
            self.find(self.unit, deepcopy(self.unit))

    def test_object_alias(self):
        for name in ('canonical_object', 'previous'):
            with self.subTest(name=name), self.assertRaises(ValueError):
                self.find(dict(self.unit, object=self.unit[name]))

    def test_unverified_pair(self):
        with self.assertRaises(ValueError):
            self.find(dict(self.unit, complete_COFF_equal=False))
