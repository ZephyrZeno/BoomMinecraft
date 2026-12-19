"""Check mixed factory, constructor and virtual helper selection before linking."""
from copy import deepcopy
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import unittest


spec = spec_from_file_location('construction', Path(__file__).resolve().parents[1] /
                               'scripts' / 'original-construction-batch-linked.py')
M = module_from_spec(spec)
spec.loader.exec_module(M)


def body(uid, cls, name, descriptor, code):
    raw = bytes.fromhex(code)
    return dict(UID=uid, Class=cls, name=name, descriptor=descriptor, Code_hex=raw.hex(),
                Code_SHA256=sha256(raw).hexdigest(), Class_SHA256=str(cls) * 64,
                emitted_PCs=[op['pc'] for op in M.BATCH.IR.stream(raw)], access=1, original_handlers=[])


def invoke(caller, pc, opcode, cp, target, name, descriptor, kind, label=None):
    return dict(caller=caller, PC=pc, end_PC=pc+3, opcode=opcode, constant=cp, target=target, kind=kind,
                member=dict(name=name, descriptor=descriptor), label=label or f'boom_m{target}')


class ConstructionBatch(unittest.TestCase):
    def setUp(self):
        self.methods = [
            body(10, 2, 'make', '()LChild;', 'bb0001 59 b70002 b0'),
            body(11, 3, '<init>', '()V', '2a b70001 2a b60003 57 2a b60003 57 b1'),
            body(12, 3, 'size', '()I', '03 ac'),
        ]
        label = 'boom_batch_call_3_3_182'
        self.calls = {
            '10': [invoke(10, 4, 183, 2, 11, '<init>', '()V', 'original-code')],
            '11': [invoke(11, 1, 183, 1, 5, '<init>', '()V', 'selected'),
                   invoke(11, 5, 182, 3, 12, 'size', '()I', 'virtual-dispatch', label),
                   invoke(11, 10, 182, 3, 12, 'size', '()I', 'virtual-dispatch', label)],
            '12': [],
        }
        self.selected = {str(r['UID']): dict(class_id=r['Class'], name=r['name'], descriptor=r['descriptor'],
                                              source_sha256=r['Class_SHA256'], code_sha256=r['Code_SHA256'])
                         for r in self.methods}
        self.site = dict(caller_methods=[11], caller_class=3, constant=3, resolved_method=12, opcode=182, table=4)
        self.sites = {label: self.site}
        self.row = dict(receiver=3, error=0, target=12)
        self.tables = {'4': dict(id=4, resolved_method=12, rows=[self.row])}

    def project(self):
        return M.project(10, self.methods, self.calls, self.selected, self.sites, self.tables)

    def reject(self):
        with self.assertRaises(ValueError):
            self.project()

    def test_constructor_and_shared_virtual_site(self):
        calls = deepcopy(self.calls)
        graph = self.project()
        self.assertEqual(graph['ordinary'], [10, 12])
        self.assertEqual(graph['constructors'], [11])
        self.assertEqual(graph['edges'], {'10': [11], '11': [12], '12': []})
        self.assertEqual(calls, self.calls)
        self.assertFalse(graph['execution_inferred'])

    def test_missing_repeated_call(self):
        self.calls['11'].pop()
        self.reject()

    def test_reversed_invocations(self):
        self.calls['11'].reverse()
        self.reject()

    def test_direct_target(self):
        self.calls['10'][0]['label'] = 'boom_m5'
        self.reject()

    def test_constructor_descriptor(self):
        self.calls['10'][0]['member']['descriptor'] = '(I)V'
        self.reject()

    def test_selected_constructor_marked_as_retained(self):
        self.calls['10'][0]['kind'] = 'selected'
        self.reject()

    def test_retained_constructor_marked_as_new(self):
        self.calls['11'][0]['kind'] = 'original-code'
        self.reject()

    def test_unreachable_leaf(self):
        self.row['target'] = 20
        self.reject()

    def test_error_cannot_make_leaf_reachable(self):
        self.row['error'] = 14
        self.reject()

    def test_changed_dispatch_constant(self):
        self.site['constant'] = 4
        self.reject()

    def test_changed_class(self):
        self.selected['11']['source_sha256'] = '0' * 64
        self.reject()

    def test_changed_leaf_code(self):
        self.methods[-1]['Code_hex'] = '04ac'
        self.reject()

    def test_unexpected_handler(self):
        self.methods[1]['original_handlers'] = [dict(start=0, end=1, target=0, catch_type=0)]
        self.reject()

    def test_missing_pc(self):
        self.methods[1]['emitted_PCs'].pop()
        self.reject()

    def test_disconnected_cycle(self):
        self.row['target'] = 11
        self.reject()

    def test_unreferenced_table(self):
        self.tables['5'] = dict(self.tables['4'], id=5)
        self.reject()


if __name__ == '__main__':
    unittest.main()
