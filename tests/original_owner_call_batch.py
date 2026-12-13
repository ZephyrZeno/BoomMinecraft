"""A grouped compilation request must preserve every original virtual call."""
import copy
import importlib.util
from pathlib import Path
import unittest

from original_entry_call_batch import Fixture


spec = importlib.util.spec_from_file_location(
    'test_owner_calls', Path(__file__).resolve().parents[1] / 'scripts/original-owner-call-batch.py')
M = importlib.util.module_from_spec(spec)
spec.loader.exec_module(M)


class OwnerCalls(unittest.TestCase):
    def setUp(self):
        self.src = Fixture()
        for m in self.src.methods:
            m['access'] = 1
        # root -> child, last, child. last -> root exercises the cycle guard.
        self.src.bodies = [bytes.fromhex('2a b60002 2a b60003 2a b60002 b1'),
                           b'\xb1', bytes.fromhex('2a b60001 b1')]
        self.root, self.child, _ = [M.B._method(self.src, self.src.cls, i, {})[0] for i in range(3)]
        self.stop = dict(verified=True, next_is_original_Java_Code_gap=True,
                         diagnostic=dict(canonical_symbol='boom_m11'), target=self.child)
        self.label = 'boom_batch_call_1_2_182'
        self.site = dict(label=self.label, caller_class=1, caller_methods=[10], constant=2, opcode=182,
                         resolved_method=11, descriptor='()V', diagnostic=None, table=6,
                         dispatch=dict(symbolic_owner=1, resolved_owner=1, resolved_index=1, interface=False),
                         class_sha256=self.src.origin['sha256'])
        self.table = dict(id=6, resolved_method=11, rows=[dict(receiver=1, target=11, error=0),
                                                       dict(receiver=2, target=40, error=0)])
        self.selection = dict(selected_methods={'10': dict(name='root', descriptor='()V', class_id=1,
                              source_sha256=self.src.origin['sha256'], code_sha256=self.root['Code_SHA256'])},
                              selected_dispatch_sites={self.label: self.site},
                              selected_dispatch_tables={'6': self.table})

    def discover(self, **kw):
        return M.discover(self.src, self.selection, self.stop, **kw)

    def test_declarations_do_not_replace_virtual_calls_or_overrides(self):
        before = copy.deepcopy(self.selection)
        out = self.discover()
        self.assertEqual(out['owner_root_uids'], [11, 12])
        self.assertEqual(out['owner_code_uids'], [10, 11, 12])
        self.assertEqual([r['PC'] for r in out['incoming_invocations']], [1, 9])
        self.assertEqual([r['UID'] for r in out['original_method_roots']], [11, 12])
        self.assertTrue(all(r['kind'] == 'virtual-dispatch' for r in out['owner_calls']))
        self.assertFalse(out['receiver_pruning'] or out['direct_call_substitution'] or out['execution_inferred'])
        self.assertEqual(self.selection, before)

    def test_batch_limit_is_explicit(self):
        out = self.discover(max_methods=1)
        self.assertEqual(out['deferred_UIDs'], [12])
        self.assertEqual(len(out['original_method_roots']), 1)

    def test_abstract_sibling_has_no_body_to_request(self):
        self.src.methods[2]['access'] = 0x401
        self.src.bodies[2] = None
        out = self.discover()
        self.assertEqual(out['owner_root_uids'], [11])
        self.assertFalse(out['owner_calls'][1]['has_Code'])

    def test_stale_original_and_false_evidence_rejected(self):
        for obj, key, value in [
                (self.stop, 'verified', False), (self.stop['diagnostic'], 'canonical_symbol', 'boom_m12'),
                (self.child, 'Code_SHA256', '0'*64), (self.site, 'class_sha256', '0'*64),
                (self.site, 'caller_methods', [11]), (self.site, 'descriptor', '()J'),
                (self.site['dispatch'], 'resolved_index', 0), (self.site['dispatch'], 'interface', True),
                (self.table, 'resolved_method', 12), (self.table['rows'][0], 'error', 1),
                (self.table['rows'][0], 'target', 40)]:
            previous = obj[key]
            try:
                obj[key] = value
                with self.subTest(key=key), self.assertRaises(ValueError):
                    self.discover()
            finally:
                obj[key] = previous

    def test_unreferenced_constant_cannot_confirm_call(self):
        self.site.update(constant=7, label='boom_batch_call_1_7_182')
        self.selection['selected_dispatch_sites'] = {self.site['label']: self.site}
        with self.assertRaisesRegex(ValueError, 'Missing original invokevirtual'):
            self.discover()


if __name__ == '__main__':
    unittest.main()
