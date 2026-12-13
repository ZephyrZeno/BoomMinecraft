"""Exercise the compiler queue from original bytecode through cyclic receiver tables."""
from copy import deepcopy
import importlib.util
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from original_entry_dispatch_batch import ClassFile


path = Path(__file__).resolve().parents[1] / 'scripts' / 'original-invocation-batch.py'
spec = importlib.util.spec_from_file_location('nested_invocation_tests', path)
M = importlib.util.module_from_spec(spec)
spec.loader.exec_module(M)


class InvocationBatch(unittest.TestCase):
    def setUp(self):
        host = ClassFile('Host', 0, [(0, 'run', '(LBase;)V', 9, '2a b60001 b1')])
        base = ClassFile('Base', 1, [(1, 'copy', '()V', 1025, None)])
        impl = ClassFile('Impl', 2, [(2, 'copy', '()V', 1, '2a b900020100 b1')])
        api = ClassFile('API', 3, [(3, 'invoke', '()V', 1025, None)])
        api.access = api.cls['access'] = 0x601
        recursive = ClassFile('Recursive', 4, [(4, 'invoke', '()V', 1, '2a b900020100 b80003 b1'),
                                                (5, 'helper', '()V', 10, 'b1')])
        native = ClassFile('Native', 5, [(6, 'invoke', '()V', 257, None)])
        done = ClassFile('Done', 6, [(7, 'invoke', '()V', 1, 'b1')])
        host.refs[1] = dict(owner='Base', name='copy', descriptor='()V', interface=False)
        impl.refs[2] = recursive.refs[2] = dict(owner='API', name='invoke', descriptor='()V', interface=True)
        recursive.refs[3] = dict(owner='Recursive', name='helper', descriptor='()V', interface=False)
        self.files = {v.name: v for v in (host, base, impl, api, recursive, native, done)}
        self.classes = [v.cls for v in self.files.values()]
        selected = {'0': host.selection(0), '7': done.selection(0)}
        self.sites = {}
        for v, cp, opcode, owner in ((host, 1, 182, 1), (impl, 2, 185, 3), (recursive, 2, 185, 3)):
            cid = v.cls['id']
            label = f'boom_batch_call_{cid}_{cp}_{opcode}'
            self.sites[label] = dict(label=label, caller_class=cid, constant=cp, opcode=opcode,
                class_sha256=v.cls['origin']['sha256'], caller_methods=[v.cls['method_ids'][0]],
                descriptor='()V', resolved_method=owner, diagnostic=None, table=owner,
                dispatch=dict(symbolic_owner=owner, resolved_owner=owner, resolved_index=0,
                              interface=opcode == 185))
        self.first, self.inner, self.cycle = self.sites
        self.tables = {}
        for owner, rows in ((1, [(2, 2)]), (3, [(4, 4), (5, 6), (6, 7), (7, 4), (8, None)])):
            self.tables[owner] = dict(id=owner, resolved_method=owner, diagnostic=None,
                interface=owner == 3, array_target=None, rows=[
                    dict(receiver=r, target=t, error=13 if t is None else 0) for r, t in rows])
        self.selection = dict(selected_methods=selected, dispatch_rows_pruned=False,
            selected_dispatch_sites={self.first: deepcopy(self.sites[self.first])},
            selected_dispatch_tables={str(k): deepcopy(t) for k, t in self.tables.items()})
        self.cache = SimpleNamespace(site=self.sites.__getitem__, table=self.tables.__getitem__)
        self.stop = self.observe(host, impl)

    def observe(self, host, target):
        selected = self.selection['selected_methods']
        caller, raw, code = M.C._method(self, host.cls, 0, selected)
        item = M.C._method(self, target.cls, 0, selected)[0]
        op = next(op for op in M.C.IR.stream(code['bytes']) if op['pc'] == 1)
        return dict(verified=True, next_is_original_Java_Code_gap=True,
                    diagnostic=dict(canonical_symbol='boom_m' + str(item['UID'])),
                    original_Context=dict(UID=caller['UID'], PC=1), target=item,
                    caller=dict(original=caller, operation=op, member=raw.member(next(iter(raw.refs)))))

    def raw(self, cls):
        return self.files[cls['name']]

    def lookup(self, loader, name):
        if loader == 'bootstrap' and name in self.files:
            return self.files[name].cls

    def scan(self, limit=10):
        with patch.object(M.V.I, '_cache', return_value=self.cache):
            return M.discover(self, self.selection, self.stop, max_methods=limit)

    def test_cycle_retained_table_and_direct_dependency(self):
        prior = deepcopy((self.selection, self.sites, self.tables))
        result = self.scan()
        self.assertEqual([r['UID'] for r in result['original_method_roots']], [2, 4, 5])
        self.assertEqual([r['site'] for r in result['sites']], list(self.sites))
        self.assertEqual(result['sites'][1]['error_rows'], [self.tables[3]['rows'][-1]])
        self.assertEqual(result['dispatch_sources'][1]['receivers'], [4, 7])
        self.assertEqual([r['status'] for r in result['dispatch_sources'][1:4]],
                         ['request', 'native', 'selected'])
        self.assertFalse(result['deferred_UIDs'] or result['compiled'] or result['executed'])
        self.assertEqual((self.selection, self.sites, self.tables), prior)

    def test_interface_as_observed_entry(self):
        impl = self.files['Impl']
        self.selection['selected_methods']['2'] = impl.selection(0)
        self.selection['selected_dispatch_sites'][self.inner] = deepcopy(self.sites[self.inner])
        self.stop = self.observe(impl, self.files['Recursive'])
        self.assertEqual([r['UID'] for r in self.scan()['original_method_roots']], [4, 5])

    def test_limit_retains_work(self):
        self.assertEqual(self.scan(1)['deferred_UIDs'], [4])
        self.assertEqual(self.scan(2)['deferred_UIDs'], [5])
        for limit in (0, False, -1):
            with self.assertRaises(ValueError):
                self.scan(limit)

    def test_new_table(self):
        self.selection['selected_dispatch_tables'].pop('3')
        self.assertFalse(self.scan()['sites'][1]['table_selected'])

    def test_count_and_reserved_byte(self):
        for suffix in ('0000', '0200', '0101'):
            with self.subTest(suffix=suffix), self.assertRaises(ValueError):
                self.files['Recursive'].bodies[0] = bytes.fromhex('2a b90002' + suffix + ' b1')
                self.scan()

    def test_wide_arguments_and_arrays(self):
        code = bytes.fromhex('b900020600')
        op = next(iter(M.C.IR.stream(code)))
        self.assertEqual(M._interface_operand(op, code, '(JD[J)V'), 2)
        with self.assertRaises(ValueError):
            M._interface_operand(op, code, '(JD)V')

    def test_receiver_table_changed(self):
        self.tables[3]['rows'].pop()
        with self.assertRaises(ValueError):
            self.scan()

    def test_conflicting_uid(self):
        self.classes.append(dict(self.classes[6]))
        with self.assertRaises(ValueError):
            self.scan()

    def test_wrong_interface_identity(self):
        for key, value in [('caller_methods', [2, 2]), ('constant', 4), ('resolved_method', 1),
                           ('class_sha256', '0' * 64), ('descriptor', '(I)V')]:
            with self.subTest(field=key), patch.dict(self.sites[self.inner], {key: value}):
                with self.assertRaises(ValueError):
                    self.scan()

    def test_original_observation_required(self):
        self.stop['original_Context']['PC'] = 0
        with self.assertRaises(ValueError):
            self.scan()


if __name__ == '__main__':
    unittest.main()
