"""Exercise invokeinterface discovery using a cached complete receiver table."""
from copy import deepcopy
import importlib.util
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from original_entry_dispatch_batch import ClassFile


path = Path(__file__).resolve().parents[1] / 'scripts' / 'original-entry-interface-batch.py'
spec = importlib.util.spec_from_file_location('test_interface_batch', path)
M = importlib.util.module_from_spec(spec)
spec.loader.exec_module(M)


class InterfaceBatch(unittest.TestCase):
    def setUp(self):
        host = ClassFile('Host', 0, [(1, 'run', '(LI;)V', 9, '2a b90001 0100 b1')])
        host.refs[1] = dict(owner='I', name='go', descriptor='()V', interface=True)
        api = ClassFile('I', 1, [(2, 'go', '()V', 1025, None)])
        api.cls['access'] = api.access = 0x601
        first = ClassFile('First', 2, [(3, 'go', '()V', 1, 'b1')])
        obs = ClassFile('Observed', 3, [(4, 'go', '()V', 17, 'b1')])
        native = ClassFile('Native', 4, [(5, 'go', '()V', 257, None)])
        old = ClassFile('Old', 5, [(6, 'go', '()V', 1, 'b1')])
        child = ClassFile('Child', 6, [])
        self.files = {c.name: c for c in (host, api, first, obs, native, old, child)}
        self.classes = [c.cls for c in self.files.values()]
        selected = {'1': host.selection(0), '6': old.selection(0)}
        caller, raw, body = M.V.CALLS._method(self, host.cls, 0, selected)
        op = next(op for op in M.V.CALLS.IR.stream(body['bytes']) if op['pc'] == 1)
        self.stop = dict(verified=True, next_is_original_Java_Code_gap=True,
                         original_Context=dict(UID=1, PC=1), diagnostic=dict(canonical_symbol='boom_m4'),
                         caller=dict(original=caller, operation=op, member=raw.member(1)),
                         target=M.V.CALLS._method(self, obs.cls, 0, selected)[0])
        label = 'boom_batch_call_0_1_185'
        self.site = dict(label=label, caller_class=0, caller_methods=[1], class_sha256=host.cls['origin']['sha256'],
                         constant=1, opcode=185, descriptor='()V', resolved_method=2, diagnostic=None,
                         dispatch=dict(symbolic_owner=1, interface=True), table=7)
        rows = [dict(receiver=r, target=t, error=0) for r, t in [(2, 3), (3, 4), (4, 5), (5, 6), (6, 3)]]
        rows.append(dict(receiver=7, target=None, error=13))
        self.table = dict(id=7, interface=True, rows=rows, resolved_method=2, array_target=None, diagnostic=None)
        self.selection = dict(selected_methods=selected, selected_dispatch_sites={label: self.site},
                              selected_dispatch_tables={'7': self.table}, dispatch_rows_pruned=False)
        site, table = deepcopy(self.site), deepcopy(self.table)
        self.reader = SimpleNamespace(site=lambda label: site, table=lambda key: table)

    def raw(self, cls):
        return self.files[cls['name']]

    def lookup(self, loader, name):
        if loader == 'bootstrap' and name in self.files:
            return self.files[name].cls

    def scan(self):
        with patch.object(M, '_cache', return_value=self.reader):
            return M.discover(self, self.selection, self.stop)

    def retained(self):
        self.stop.update(actual_build='before', actual_PE='linked', original_Context=dict(UID=88, PC=0))
        self.selection.update(selected_classes=[
            dict(class_id=c['id'], source_sha256=c['origin']['sha256']) for c in self.classes],
            unprovided_diagnostic_symbols=['boom_m4', 'boom_m3'])
        call = dict(label=self.site['label'], Class='Host', UID=1, name='run', PCs=[1], CP=1,
                    member=self.files['Host'].member(1), table=7, receivers=[3],
                    Code_SHA256=self.selection['selected_methods']['1']['code_sha256'])
        return dict(verified=True, actual_build='before', actual_PE='linked', pending_diagnostic='boom_m4',
                    linked_new_body=False, incoming=call, dispatch=dict(tables=1, sites=1, rows=6))

    def scan_retained(self, route):
        with patch.object(M, '_cache', return_value=self.reader):
            return M.discover_retained(self, self.selection, self.stop, route)

    def following(self, *, pc=1, **options):
        host = self.files['Host']
        # The latter two interface instructions share the same constant pool entry.
        host.bodies[0] = bytes.fromhex('2a b60002 2a b90001 0100 2a b90001 0100 b1')
        host.refs[2] = dict(owner='Host', name='start', descriptor='()V', interface=False)
        selected = self.selection['selected_methods']
        selected['1'] = host.selection(0)
        caller, raw, code = M.V.CALLS._method(self, host.cls, 0, selected)
        op = next(i for i in M.V.CALLS.IR.stream(code['bytes']) if i['pc'] == pc)
        anchor = dict(original=caller, operation=op, member=raw.member(2 if pc == 1 else 1))
        before = deepcopy(self.selection)
        with patch.object(M, '_cache', return_value=self.reader):
            result = M.following_leaves(self, self.selection, anchor, **options)
        self.assertEqual(before, self.selection)
        return result

    def test_following_leaves_keep_rows_and_separate_evidence(self):
        self.retained()
        result = self.following()
        self.assertEqual([m['UID'] for m in result['original_method_roots']], [3, 4])
        site, = result['sites']
        self.assertEqual(site['PC'], 5)
        self.assertEqual(site['table'], self.table)
        self.assertEqual(site['implementations'][0]['receivers'], [2, 6])
        self.assertEqual(site['errors'], [self.table['rows'][-1]])
        self.assertFalse(result['execution_inferred'] or result['receiver_pruning']
                         or result['direct_call_substitution'] or result['executed'])

    def test_following_ignores_earlier_sites(self):
        self.retained()
        self.assertEqual(self.following(pc=11)['sites'], [])

    def test_following_filters_direct_and_dynamic_calls(self):
        self.retained()
        for op in ('b60001', 'b70001', 'b80001', 'b90001 0100', 'ba0001 0000'):
            self.files['First'].bodies[0] = bytes.fromhex(op + ' b1')
            self.assertEqual(self.following()['sites'][0]['eligible'], [4])

    def test_following_requires_both_state_and_pending_symbol(self):
        self.retained()
        self.selection['selected_classes'][2]['source_sha256'] = 'stale'
        self.selection['unprovided_diagnostic_symbols'].remove('boom_m4')
        self.assertEqual(self.following()['sites'], [])

    def test_following_bounds_do_not_prune_rows(self):
        self.retained()
        self.assertEqual(self.following(max_rows=5)['sites'], [])
        site, = self.following(max_methods=1)['sites']
        self.assertEqual(site['eligible'], [3])
        self.assertEqual(site['table'], self.table)

    def test_following_rejects_invalid_limits(self):
        self.retained()
        for key in ('max_methods', 'max_rows'):
            for value in (0, True, -1):
                with self.assertRaises(ValueError):
                    self.following(**{key: value})

    def test_following_checks_cached_table(self):
        self.retained()
        self.table['rows'].pop()
        with self.assertRaises(ValueError):
            self.following()

    def test_following_rejects_unrelated_caller(self):
        self.retained()
        self.site['caller_methods'] = [88]
        with self.assertRaises(ValueError):
            self.following()

    def test_following_rejects_pruned_selection(self):
        self.retained()
        self.selection['dispatch_rows_pruned'] = True
        with self.assertRaises(ValueError):
            self.following()

    def test_retained_route_preserves_outer_context(self):
        route = self.retained()
        original = deepcopy(self.stop)
        result = self.scan_retained(route)
        self.assertEqual(original, self.stop)
        self.assertEqual([w['UID'] for w in result['witnesses']], [4, 3])
        self.assertEqual(result['witnesses'][1]['receivers'], [2, 6])
        self.assertEqual(result['invocation_opcode'], 185)
        self.assertEqual(len(result['error_rows']), 1)
        self.assertFalse(result['execution_inferred'])

    def test_stale_linked_route(self):
        route = self.retained()
        for key, value in [('actual_PE', 'other'), ('actual_build', 'old'),
                           ('pending_diagnostic', 'boom_m3'), ('linked_new_body', True)]:
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.scan_retained(dict(route, **{key: value}))

    def test_retained_caller_coordinates(self):
        route = self.retained()
        for key, value in [('PCs', [0]), ('CP', 2), ('UID', 6), ('Code_SHA256', 'stale'),
                           ('receivers', [2]), ('table', 8)]:
            call = dict(route['incoming'], **{key: value})
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.scan_retained(dict(route, incoming=call))

    def test_missing_class_state_or_diagnostic(self):
        for key in ('selected_classes', 'unprovided_diagnostic_symbols'):
            route = self.retained()
            self.selection[key].clear()
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.scan_retained(route)

    def test_observed_first_with_distinct_inherited_receivers(self):
        before = deepcopy(self.selection)
        result = self.scan()
        self.assertEqual([r['UID'] for r in result['original_method_roots']], [4, 3])
        self.assertEqual(result['dispatch_sources'][1]['receivers'], [2, 6])
        self.assertEqual([r['status'] for r in result['dispatch_sources']],
                         ['request', 'request', 'native', 'selected'])
        self.assertEqual(result['error_rows'], [self.table['rows'][-1]])
        self.assertEqual(self.selection, before)
        self.assertFalse(result['linked'] or result['executed'])

    def test_cache_difference(self):
        self.table['rows'].pop()
        with self.assertRaises(ValueError):
            self.scan()

    def test_wrong_caller_site(self):
        self.site['caller_methods'].clear()
        with self.assertRaises(ValueError):
            self.scan()

    def test_missing_target(self):
        self.table['rows'].pop(1)
        self.reader.table = lambda key: self.table
        with self.assertRaises(ValueError):
            self.scan()

    def test_wrong_interface_loader(self):
        self.files['I'].cls['access'] = 1
        with self.assertRaises(ValueError):
            self.scan()

    def test_mismatched_original_code(self):
        self.files['Observed'].bodies[0] = bytes.fromhex('00 b1')
        with self.assertRaises(ValueError):
            self.scan()

    def test_unexpected_implementation_descriptor(self):
        self.files['First'].methods[0]['descriptor'] = '(I)V'
        with self.assertRaises(ValueError):
            self.scan()

    def test_ambiguous_owner(self):
        self.classes.append(self.files['First'].cls)
        with self.assertRaises(ValueError):
            self.scan()
