"""Check constructor dispatch evidence before accepting linked query batches."""
from copy import deepcopy
from hashlib import sha256
from struct import pack
from importlib.util import module_from_spec, spec_from_file_location
import json
from pathlib import Path
import unittest
from unittest.mock import patch

import original_entry_auto_batch as auto


spec = spec_from_file_location('linked_constructor_predicates', Path(__file__).resolve().parents[1]
                               / 'scripts' / 'original-constructor-predicates-linked.py')
L = module_from_spec(spec)
spec.loader.exec_module(L)


class ConstructorCalls(unittest.TestCase):
    def setUp(self):
        self.fx = auto.ConstructorPredicates()
        self.fx.setUp()
        self.addCleanup(self.fx.doCleanups)
        self.host = self.fx.stop['context_location']['original']
        self.request = self.fx.group()['request']
        reader = auto.M.ENTRY.DIAG.BATCH.Q.V.I._cache(self.fx.sources)
        scope = patch.object(L.VIRTUAL.I, '_cache', return_value=reader)
        scope.start()
        self.addCleanup(scope.stop)

    def plan(self):
        return L.constructor_calls(self.fx.sources, self.fx.selection, self.request, self.host)

    def test_source_and_json_results_match(self):
        original = deepcopy(self.request)
        expected = self.plan()
        self.assertEqual(original, self.request)
        self.request = json.loads(json.dumps(self.request))
        self.assertEqual(expected, self.plan())
        method, calls = expected
        self.assertEqual(method['UID'], 10)
        self.assertEqual([r['PC'] for r in calls], [1, 6, 11])
        self.assertEqual([r['constant'] for r in calls], [1, 2, 2])
        self.assertTrue(all(r['end_PC'] in method['emitted_PCs'] for r in calls))

    def test_removed_occurrence(self):
        self.request['constructor_sites'].pop()
        with self.assertRaises(ValueError):
            self.plan()

    def test_changed_error(self):
        self.request['constructor_sites'][1]['error_rows'][0]['error'] += 1
        with self.assertRaises(ValueError):
            self.plan()

    def test_different_method(self):
        self.request['constructor_sites'][1]['groups'] = {11: [0]}
        with self.assertRaises(ValueError):
            self.plan()

    def test_duplicate_numeric_key(self):
        self.request['constructor_sites'][0]['groups']['11'] = [0]
        with self.assertRaises(ValueError):
            self.plan()

    def test_invalid_group_key(self):
        for key in ['-1', ' 11', '011', True, '11.0', '1_1']:
            with self.subTest(key=key), self.assertRaises(ValueError):
                L._canonical(dict(groups={key: [0]}))

    def test_missing_compiler_request(self):
        self.request['original_method_roots'] = [row for row in self.request['original_method_roots']
                                                if row['UID'] != 12]
        with self.assertRaises(ValueError):
            self.plan()

    def test_other_peer(self):
        self.request['constructor_peer_ids'] = [13]
        with self.assertRaises(ValueError):
            self.plan()

    def test_duplicate_peer(self):
        self.request['constructor_peer_ids'].append(12)
        with self.assertRaises(ValueError):
            self.plan()

    def test_changed_constructor_code(self):
        self.fx.file.bodies[0] = self.fx.file.bodies[0][5:]
        with self.assertRaises(ValueError):
            self.plan()

    def test_unselected_constructor(self):
        self.host['already_selected_Code'] = False
        with self.assertRaises(ValueError):
            self.plan()

    def test_pruned_table(self):
        self.fx.selection['dispatch_rows_pruned'] = True
        with self.assertRaises(ValueError):
            self.plan()


class SelectorCalls(unittest.TestCase):
    def setUp(self):
        self.fx = auto.ConstructorSelectors()
        self.fx.setUp()
        self.addCleanup(self.fx.doCleanups)
        self.host = self.fx.stop['context_location']['original']
        self.request = json.loads(json.dumps(self.fx.group()['request']))
        reader = auto.M.ENTRY.DIAG.BATCH.Q.V.I._cache(self.fx.sources)
        scope = patch.object(L.VIRTUAL.I, '_cache', return_value=reader)
        scope.start()
        self.addCleanup(scope.stop)

    def plan(self):
        return L.constructor_calls(self.fx.sources, self.fx.selection, self.request, self.host)

    def test_different_query_class_and_repeated_invocation(self):
        before = deepcopy(self.request)
        method, calls = self.plan()
        self.assertEqual(method['UID'], 20)
        self.assertEqual([r['PC'] for r in calls], [1, 6, 11])
        self.assertEqual([r['member']['name'] for r in calls], ['first', 'second', 'second'])
        self.assertEqual(self.request, before)

    def test_changed_selector_code(self):
        self.fx.grid.bodies[1] = self.fx.grid.bodies[0]
        with self.assertRaises(ValueError):
            self.plan()

    def test_changed_field_type(self):
        self.fx.grid.refs[2]['descriptor'] = 'LWrong;'
        with self.assertRaises(ValueError):
            self.plan()

    def test_changed_invocation_target(self):
        self.request['calls'][-1]['target'] += 1
        with self.assertRaises(ValueError):
            self.plan()

    def test_lost_error_row(self):
        self.request['virtual_sites'][-1]['error_rows'].clear()
        with self.assertRaises(ValueError):
            self.plan()

    def test_repeated_method(self):
        self.request['original_method_roots'].append(self.request['original_method_roots'][-1])
        with self.assertRaises(ValueError):
            self.plan()

    def test_missing_call(self):
        self.request['calls'].pop()
        with self.assertRaises(ValueError):
            self.plan()

    def test_missing_query_marker(self):
        self.fx.selection['unprovided_diagnostic_symbols'].remove('boom_m22')
        with self.assertRaises(ValueError):
            self.plan()

    def test_selector_already_provided(self):
        self.fx.selection['selected_methods']['22'] = self.fx.grid.selection(1)
        with self.assertRaises(ValueError):
            self.plan()


class PredicateConstants(unittest.TestCase):
    def setUp(self):
        self.root = dict(UID=8, ClassID=2, name='flag', descriptor='(LX;)Z', access=4, Code_length=2,
                         already_selected_Code=False, origin=dict(sha256='c' * 64))
        self.method = dict(UID=8, Class=2, name='flag', descriptor='(LX;)Z', access=4, Class_SHA256='c' * 64,
                           max_stack=1, max_locals=2, emitted_PCs=[0, 1], original_handlers=[],
                           deferred_types=[], bindings=[])
        self.request = dict(verified=True, table=19, direct_method_ids=[8], observed_method=8,
                            original_method_roots=[self.root], dispatch_rows_pruned=False,
                            execution_inferred=False, predicate_receivers=[dict(UID=8, receivers=[3, 4])])
        self.table = dict(id=19, interface=False, diagnostic=None, rows=[
            dict(receiver=3, target=8, error=0), dict(receiver=4, target=8, error=0),
            dict(receiver=5, target=9, error=0), dict(receiver=6, target=None, error=14)])
        self.start = 0x4000
        self.symbols = dict(boom_exception_materialize=0x7000, boom_trace_pool=0x8000, boom_trace_leave=0x9000)
        self.asm = ''.join(f'boom_m8_body_L{pc}:\n    mov DWORD PTR [rsp+240], {pc}\n' for pc in (0, 1))
        self.build(1)

    def build(self, value):
        code = bytes([3 + value, 172])
        self.method.update(Code_hex=code.hex(), Code_SHA256=sha256(code).hexdigest())
        self.root['Code_SHA256'] = self.method['Code_SHA256']
        hx = bytes.fromhex
        body = bytearray.fromhex('4881ec 18010000 c78424 f0000000 00000000 48c7c0')
        body += pack('<I', value)
        body += hx('48898424 d0000000 c78424 f0000000 01000000 8b8424 d0000000 83e001 eb0c 488b4c2430 e8')
        body += pack('<i', 0x7000 - self.start - len(body) - 4)
        body += hx('33c0 48898424 08010000 488d0d')
        body += pack('<i', 0x8000 - self.start - len(body) - 4)
        body += hx('488d9424 d8000000 4c8b442430 e8')
        body += pack('<i', 0x9000 - self.start - len(body) - 4)
        body += hx('488b8424 08010000 4c8b542430 41ff4a0c eb1e') + bytes(30) + hx('4881c4 18010000 c3')
        self.body = body

    def verify(self):
        roots = L._predicate_rows(self.request, [self.method], self.table)
        return L._constant_body(self.body, self.start, self.symbols, self.asm, self.method, roots[8])

    def test_both_constant_results(self):
        before = deepcopy(self.table)
        for value in (0, 1):
            self.build(value)
            self.assertEqual(self.verify()['value'], value)
        self.assertEqual(self.table, before)

    def test_wrong_constant_or_result(self):
        for pattern in ('48c7c0 01000000', '48898424 d0000000', '8b8424 d0000000', '83e001',
                        'eb0c', '48898424 08010000', '488b8424 08010000', 'eb1e', '4881c4 18010000'):
            with self.subTest(code=pattern):
                data = bytes.fromhex(pattern)
                pos = self.body.index(data) + len(data) - 1
                self.body[pos] ^= 1
                self.assertRaises(ValueError, self.verify)
                self.body[pos] ^= 1

    def test_different_reference_or_code(self):
        for change in (dict(UID=11), dict(Class=3), dict(name='other'), dict(access=9),
                       dict(descriptor='(LX;)I'), dict(Code_hex='05ac'), dict(Code_SHA256='d' * 64),
                       dict(Class_SHA256='d' * 64), dict(emitted_PCs=[0, 2]), dict(max_stack=2),
                       dict(max_locals=1), dict(original_handlers=[1]), dict(bindings=[1])):
            with self.subTest(change=change), self.assertRaises(ValueError):
                L._constant_body(self.body, self.start, self.symbols, self.asm,
                                 dict(self.method, **change), self.root)

    def test_wrong_runtime_reference(self):
        for name in self.symbols:
            with self.subTest(symbol=name):
                self.symbols[name] += 4
                self.assertRaises(ValueError, self.verify)
                self.symbols[name] -= 4

    def test_duplicate_receiver(self):
        self.table['rows'].append(self.table['rows'][0])
        self.assertRaises(ValueError, self.verify)

    def test_wrong_implementation(self):
        self.table['rows'][0]['target'] = 9
        self.assertRaises(ValueError, self.verify)

    def test_lost_dispatched_receiver(self):
        self.request['predicate_receivers'][0]['receivers'].pop()
        self.assertRaises(ValueError, self.verify)

    def test_error_row_cannot_count_as_implementation(self):
        self.table['rows'][1]['error'] = 14
        self.assertRaises(ValueError, self.verify)

    def test_extra_body(self):
        self.assertRaises(ValueError, L._predicate_rows, self.request, [self.method, self.method], self.table)

    def test_unobserved_or_pruned_table(self):
        for change in (dict(observed_method=7), dict(dispatch_rows_pruned=True), dict(execution_inferred=True)):
            with self.subTest(change=change), self.assertRaises(ValueError):
                L._predicate_rows(dict(self.request, **change), [self.method], self.table)


if __name__ == '__main__':
    unittest.main()
