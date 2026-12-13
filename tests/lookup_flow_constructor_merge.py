"""Independent constructor and class map changes must agree in both orders."""
import importlib.util
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest


path = Path(__file__).resolve().parents[1] / 'scripts' / 'lookup-flow-constructor-merge.py'
spec = importlib.util.spec_from_file_location('lookup_flow_constructor_merge_source', path)
M = importlib.util.module_from_spec(spec)
spec.loader.exec_module(M)


class ConstructorMapMerge(unittest.TestCase):
    def write(self, name, text):
        target = self.root / name
        target.write_bytes(text.encode('utf8'))
        return M.D.artifact(target)

    def setUp(self):
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.slots = [dict(type_id=2), dict(type_id=3)]
        self.model = dict(records=[dict(owner=1, slot=0, method=7, descriptor='()V',
            code_sha256='code', source_sha256='origin', available=True, parameters=[],
            noninstantiable=False)])
        self.selection = dict(selected_classes=[dict(class_id=1)], selected_methods={
            '7': dict(class_id=1, name='<init>', descriptor='()V', code_sha256='code',
                      source_sha256='origin')})
        self.original = (M.START + ' QWORD 0,0\n QWORD 0,0\n\n' +
                         M.C.C.selected_sites(self.model, [1], {})[0] + '.code\nEND\n')
        self.base = dict(role=M.ROLE, complete_COFF_equal=True, object='base.obj',
                         assembly=self.write('base.asm', self.original))
        self.ctor, _ = M.C.project(self.original, self.model, self.selection)
        self.current = dict(role=M.ROLE, object='current.obj', previous='base.obj',
                            complete_COFF_equal=True, assembly=self.write('current.asm', self.ctor))
        self.prior = M._append(self.base, 2, [2, 3])
        self.hidden = self.prior.pop('text')
        self.prior['assembly'] = self.write('prior.asm', self.hidden)

    def merge(self):
        return M.project(self.base, self.current, self.prior, 2, self.slots,
                         self.model, self.selection)

    def test_exact_both_ways(self):
        result, proof = self.merge()
        self.assertEqual(result['original_assembly'], self.current['assembly'])
        self.assertEqual(result['replaced_object'], 'current.obj')
        self.assertEqual(proof['ready_indices'], [0])
        self.assertTrue(proof['both_orders_exact'])
        self.assertFalse(proof['linked'] or proof['executed'] or proof['actual_graph_installed'])
        for line in (' QWORD OFFSET provider_cinvoke_site0,0\n', ' QWORD OFFSET boom_class2,0\n',
                     ' QWORD OFFSET boom_class3,0\n'):
            self.assertEqual(result['text'].count(line), 1)

    def test_wrong_parent(self):
        self.current['previous'] = 'other.obj'
        with self.assertRaises(ValueError):
            self.merge()

    def test_unverified_pair(self):
        self.current['complete_COFF_equal'] = False
        with self.assertRaises(ValueError):
            self.merge()

    def test_slot_sequence(self):
        for ids in ([], [True, 3], [2.0, 3], [2, 2], [1, 2], [2, 4], [3, 2]):
            self.slots = [dict(type_id=i) for i in ids]
            with self.subTest(ids=ids), self.assertRaises(ValueError):
                self.merge()

    def test_prior_source_drift_with_new_hash(self):
        self.prior['assembly'] = self.write('extra.asm', self.hidden + '; extra\n')
        with self.assertRaises(ValueError):
            self.merge()

    def test_changed_proof(self):
        self.prior['edits'][0]['after_sha256'] = 'wrong'
        with self.assertRaises(ValueError):
            self.merge()

    def test_current_source_drift_with_new_hash(self):
        self.current['assembly'] = self.write('changed.asm', self.ctor.replace('.code', '.data'))
        with self.assertRaises(ValueError):
            self.merge()

    def test_ctor_identity(self):
        self.selection['selected_methods']['7']['source_sha256'] = 'changed'
        with self.assertRaises(ValueError):
            self.merge()

    def test_already_imported(self):
        self.base['assembly'] = self.write('used.asm', 'EXTERN boom_class2:BYTE\n' + self.original)
        with self.assertRaises(ValueError):
            M._append(self.base, 2, [2, 3])

    def test_prefixes_must_be_disjoint_and_payloads_identical(self):
        a, b = 'EXTERN a:BYTE\n', 'EXTERN b:BYTE\n'
        M._compare(a + b + 'END\n', b + a + 'END\n', a, b)
        with self.assertRaises(ValueError):
            M._compare(a + a, a + a, a, a)
        with self.assertRaises(ValueError):
            M._compare(a + b + 'END\n', b + a + 'other\n', a, b)
