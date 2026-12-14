"""Test dependency priority and exact source identity in owner-level compilation batches."""
from copy import deepcopy
from hashlib import sha256
import importlib.util
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch


spec = importlib.util.spec_from_file_location(
    'entry_owner_leaves', Path(__file__).resolve().parents[1] / 'scripts/original-entry-owner-leaves.py')
L = importlib.util.module_from_spec(spec)
spec.loader.exec_module(L)


class OwnerLeaves(unittest.TestCase):
    def setUp(self):
        methods = [dict(name=name, descriptor='()V', access=flags, body=bytes.fromhex(code)) for name, flags, code in (
            ('before', 1, 'b1'), ('run', 1, 'b80001b1'), ('required', 9, 'b1'),
            ('<init>', 1, 'b1'), ('<clinit>', 8, 'b1'), ('static', 9, 'b1'),
            ('native', 0x101, ''), ('abstract', 0x401, ''), ('after', 1, '10b657b1'),
            ('invokes', 1, 'b80001b1'), ('dynamic', 1, 'ba00020000b1'))]
        self.cls = dict(id=0, name='p/Owner', access=1, method_ids=list(range(20, 20 + len(methods))),
                        origin=dict(loader='bootstrap', sha256='a' * 64))
        self.classes = [self.cls]
        self.decl = SimpleNamespace(name='p/Owner', access=1, methods=methods,
                                    code=lambda m: dict(bytes=m['body']) if m['body'] else None,
                                    member=lambda _: dict(owner='p/Owner', name='required',
                                                          descriptor='()V', interface=False))
        target, _, _ = L.CODE._method(self, self.cls, 1, {})
        self.stop = dict(verified=True, next_is_original_Java_Code_gap=True, target=target, actual_build='build',
                         actual_PE='image', actual_observation='entry', diagnostic=dict(canonical_symbol='boom_m21'))
        self.selection = dict(selected_methods={}, dispatch_rows_pruned=False)

    def raw(self, cls):
        return self.decl

    def lookup(self, loader, name):
        if (loader, name) == ('bootstrap', 'p/Owner'):
            return self.cls

    def prepare(self, limit=512):
        with patch.object(L.ENTRY.BATCH.Q.V.I, '_cache', return_value={}):
            return L.prepare(self, self.selection, self.stop, max_methods=limit)

    def test_required_requests_first_and_instruction_boundaries(self):
        before = deepcopy((self.stop, self.selection))
        result = self.prepare()
        self.assertEqual([r['method_id'] for r in result['compiler_requests']], [21, 22, 20, 28])
        self.assertEqual(result['additional_leaf_ids'], [20, 28])
        self.assertEqual(result['direct_method_ids'], [21, 22])
        self.assertEqual([e['target'] for e in result['calls']], [22])
        self.assertFalse(result['compiled'] or result['linked'] or result['execution_inferred'])
        self.assertEqual(before, (self.stop, self.selection))

    def test_optional_bodies_do_not_displace_dependencies(self):
        self.assertEqual(self.prepare(3)['additional_leaf_ids'], [20])
        self.assertEqual(self.prepare(2)['additional_leaf_ids'], [])
        with self.assertRaises(ValueError):
            self.prepare(1)

    def test_selected_sibling_not_compiled_again(self):
        self.selection['selected_methods']['20'] = dict(class_id=0, name='before', descriptor='()V',
            code_sha256=sha256(bytes.fromhex('b1')).hexdigest(), source_sha256='a' * 64)
        self.assertEqual(self.prepare()['additional_leaf_ids'], [28])

    def test_invalid_limits(self):
        for limit in (True, 0, -1, 4097):
            with self.subTest(limit=limit), self.assertRaises(ValueError):
                self.prepare(limit)

    def test_reject_ambiguous_method_inventory(self):
        self.cls['method_ids'][-1] = 20
        with self.assertRaises(ValueError):
            self.prepare()

    def test_reject_changed_observed_code(self):
        self.decl.methods[1]['body'] = bytes.fromhex('b1')
        with self.assertRaises(ValueError):
            self.prepare()


if __name__ == '__main__':
    unittest.main()
