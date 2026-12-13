"""Original bytecode dependency batches from a single unresolved entry."""
import copy
import hashlib
import importlib.util
from pathlib import Path
import unittest


path = Path(__file__).resolve().parents[1] / 'scripts/original-entry-call-batch.py'
spec = importlib.util.spec_from_file_location('entry_call_tests', path)
M = importlib.util.module_from_spec(spec)
spec.loader.exec_module(M)


class Fixture:
    name = 'app/T'
    access = 1

    def __init__(self):
        self.origin = dict(loader='vanilla-application', sha256='f' * 64)
        self.cls = dict(origin=self.origin, id=1, name=self.name, access=self.access, method_ids=[10, 11, 12])
        self.methods = [dict(name='root', descriptor='()V', access=9),
                        dict(name='child', descriptor='()V', access=9),
                        dict(name='last', descriptor='()V', access=9)]
        self.bodies = [bytes.fromhex('b80002 b80002 b1'), bytes.fromhex('b80001 b80003 b1'), b'\xb1']

    def raw(self, cls):
        return self

    def lookup(self, loader, name):
        return self.cls if (loader, name) == (self.origin['loader'], self.name) else None

    def code(self, method):
        body = self.bodies[self.methods.index(method)]
        return None if body is None else dict(bytes=body)

    def member(self, index):
        method = self.methods[index - 1]
        return dict(owner=self.name, name=method['name'], descriptor=method['descriptor'])


class EntryCalls(unittest.TestCase):
    def setUp(self):
        self.src = Fixture()
        self.selection = dict(selected_methods={})
        self.stop = dict(verified=True, next_is_original_Java_Code_gap=True,
                         diagnostic=dict(canonical_symbol='boom_m10'))
        self.root(self.src.bodies[0])

    def root(self, body):
        self.src.bodies[0] = body
        self.stop['target'] = dict(UID=10, ClassID=1, Class=self.src.name, origin=copy.deepcopy(self.src.origin),
            name='root', descriptor='()V', access=9, Code_length=len(body),
            Code_SHA256=hashlib.sha256(body).hexdigest(), already_selected_Code=False)

    def discover(self, **kwargs):
        return M.discover(self.src, self.selection, self.stop, **kwargs)

    def test_multiple_roots_precede_shared_direct_calls(self):
        first = self.stop['target']
        last, _, _ = M._method(self.src, self.src.cls, 2, {})
        roots = [first, last]
        result = M.discover_roots(self.src, self.selection, roots)
        self.assertEqual([r['UID'] for r in result['original_method_roots']], [10, 12, 11])
        self.assertEqual(len(result['calls']), 4)
        partial = M.discover_roots(self.src, self.selection, roots, max_methods=2)
        self.assertEqual(partial['deferred_UIDs'], [11])
        self.assertFalse(partial['linked'] or partial['executed'])

    def test_all_roots_checked_before_applying_batch_limit(self):
        first = self.stop['target']
        last, _, _ = M._method(self.src, self.src.cls, 2, {})
        for targets in ([], [first, first], [first, dict(last, Code_SHA256='0'*64)]):
            with self.subTest(targets=targets), self.assertRaises(ValueError):
                M.discover_roots(self.src, self.selection, targets, max_methods=1)

    def test_cycle_keeps_all_sites_without_recompiling(self):
        batch = self.discover()
        self.assertEqual([r['UID'] for r in batch['original_method_roots']], [10, 11, 12])
        self.assertEqual([(e['caller'], e['PC'], e['target']) for e in batch['calls']],
                         [(10, 0, 11), (10, 3, 11), (11, 0, 10), (11, 3, 12)])
        self.assertEqual(batch['deferred_UIDs'], [])
        for key in ('compiled', 'linked', 'executed', 'full_game_ready'):
            self.assertFalse(batch[key])

    def test_limit_preserves_pending_uid(self):
        self.assertEqual(self.discover(max_methods=1)['deferred_UIDs'], [11])
        self.assertEqual(self.discover(max_methods=2)['deferred_UIDs'], [12])
        for invalid in (0, True, -1):
            with self.assertRaises(ValueError):
                self.discover(max_methods=invalid)

    def test_method_identity_and_digest(self):
        actual = self.stop['target']
        for field, value in [('Code_SHA256', '0' * 64), ('UID', 11), ('descriptor', '(I)V'), ('ClassID', 4)]:
            self.stop['target'] = dict(actual, **{field: value})
            with self.assertRaises(ValueError):
                self.discover()
        self.stop['target'] = actual
        self.stop['diagnostic']['canonical_symbol'] = 'boom_m11'
        with self.assertRaises(ValueError):
            self.discover()

    def test_selected_callee_must_match_source(self):
        self.selection['selected_methods']['11'] = dict(class_id=1, name='child', descriptor='()V',
            code_sha256=hashlib.sha256(self.src.bodies[1]).hexdigest(), source_sha256=self.src.origin['sha256'])
        self.assertEqual([e['kind'] for e in self.discover()['calls']], ['selected', 'selected'])
        self.selection['selected_methods']['11']['code_sha256'] = '0' * 64
        with self.assertRaises(ValueError):
            self.discover()

    def test_unresolved_edges_are_not_roots(self):
        self.root(bytes.fromhex('b90002 0100 ba0002 0000 b1'))
        self.assertEqual([e['kind'] for e in self.discover()['calls']], ['interface-dispatch', 'invokedynamic'])

    def test_native_remains_explicit(self):
        self.src.methods[1]['access'] |= 0x100
        self.src.bodies[1] = None
        self.assertEqual([e['kind'] for e in self.discover()['calls']], ['native', 'native'])

    def test_virtual_requires_final_or_private_target(self):
        self.root(bytes.fromhex('b60002 b1'))
        self.src.methods[1]['access'] = 1
        self.assertEqual(self.discover()['calls'][0]['kind'], 'virtual-dispatch')
        for access in (2, 17):
            self.src.methods[1]['access'] = access
            self.assertEqual(self.discover()['calls'][0]['kind'], 'original-code')

    def test_nonprivate_special_retains_resolution(self):
        self.root(bytes.fromhex('b70002 b1'))
        self.src.methods[1]['access'] = 1
        self.assertEqual(self.discover()['calls'][0]['kind'], 'special-resolution')

    def test_requires_real_original_input(self):
        self.src.origin['generated'] = True
        with self.assertRaises(ValueError):
            self.discover()


if __name__ == '__main__':
    unittest.main()
