"""Ensure interface method handles retain complete receiver dispatch."""
from copy import deepcopy
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import unittest


path = Path(__file__).resolve().parents[1] / 'scripts' / 'method-handle-interface-dispatch-source.py'
spec = spec_from_file_location('interface_directory', path)
M = module_from_spec(spec)
spec.loader.exec_module(M)


class InterfaceDirectory(unittest.TestCase):
    def setUp(self):
        self.cls = dict(id=2, name='example/Clock', access=0x601, method_ids=[6, 7],
                        origin=dict(sha256='a'*64, loader='bootstrap'))
        self.method = dict(id=7, class_id=2, class_sha256='a'*64, access=0x401,
                           symbol=dict(loader='bootstrap', owner='example/Clock',
                                       name='read', descriptor='()J'))
        self.table = dict(id=11, resolved_method=7, interface=True, diagnostic=None,
                          array_target=None, array_error=13,
                          rows=[dict(receiver=4, target=12, error=0),
                                dict(receiver=5, target=None, error=14)])
        self.selection = dict(dispatch_rows_pruned=False, selected_dispatch_tables={'11': self.table},
                              selected_dispatch_data_sha256={'boom_batch_vtable11': 'b'*64})
        self.symbols = {'boom_batch_vtable11'}

    def model(self):
        return M.directory_model(self.selection, {'2': self.cls}, {'7': self.method},
                                 type_capacity=10, method_capacity=20, source_epoch=12,
                                 namespace_token=19, table_symbols=self.symbols)

    def reject(self, item, key, values):
        for value in values:
            with self.subTest(field=key, value=value), self.assertRaises(ValueError):
                before = item[key]
                try:
                    item[key] = value
                    self.model()
                finally:
                    item[key] = before

    def test_full_dispatch_with_an_error_row(self):
        original = deepcopy(self.selection)
        plan = self.model()
        self.assertEqual(plan['rows'], [dict(method_uid=7, holder=2, declared_slot=1,
                                              table_id=11, access=0x401)])
        asm = M.directory_assembly(plan)
        self.assertIn('lea r8,boom_batch_vtable11', asm)
        self.assertIn('QWORD OFFSET boom_t2,OFFSET boom_t2', asm)
        self.assertIn('jmp boom_batch_virtual_invoke', asm)
        self.assertNotIn('boom_m12', asm)
        self.assertEqual(self.selection, original)

    def test_default_and_empty_receiver_set(self):
        self.method['access'] = 1
        self.table['rows'] = []
        self.assertIn('boom_mhn_interface_dispatch_7', M.directory_assembly(self.model()))

    def test_object_methods_are_separate(self):
        self.cls.update(name='java/lang/Object', access=0x21)
        self.method['symbol'].update(owner='java/lang/Object', name='hashCode', descriptor='()I')
        self.method['access'] = 0x101
        self.table.update(array_error=0, array_target=7)
        result = self.model()
        self.assertEqual(result['object_methods'], [7])
        self.assertEqual(result['rows'], [])
        with self.assertRaises(ValueError):
            M.directory_assembly(result)
        self.reject(self.table, 'array_target', [None, 6])

    def test_source_identity(self):
        self.reject(self.method, 'class_sha256', ['b'*64])
        self.reject(self.method['symbol'], 'loader', ['application'])
        self.reject(self.method['symbol'], 'owner', ['example/Other'])
        self.reject(self.method['symbol'], 'name', ['<init>', '<clinit>'])
        self.reject(self.cls, 'method_ids', [[6], [6, 7, 7]])

    def test_unsupported_members(self):
        self.reject(self.method, 'access', [True, 0, 2, 9, 0x11, 0x101, 0x400])
        self.reject(self.cls, 'access', [1, 0x201, 0x611, 0x8601])

    def test_pruned_unlinked_or_diagnostic(self):
        self.reject(self.selection, 'dispatch_rows_pruned', [True, 0])
        self.reject(self.table, 'diagnostic', [0, 25])
        self.reject(self.selection, 'selected_dispatch_data_sha256', [{}])
        self.symbols.clear()
        with self.assertRaises(ValueError):
            self.model()

    def test_invalid_receiver_rows(self):
        good, error = self.table['rows']
        self.reject(self.table, 'rows', [[error, good], [good, good]])
        self.reject(good, 'receiver', [True, -1, 10])
        self.reject(good, 'target', [None, -1, 20])
        self.reject(error, 'error', [0, -1])
        self.reject(error, 'target', [12])
        self.reject(self.table, 'array_error', [0])

    def test_duplicate_table_for_declaration(self):
        self.selection['selected_dispatch_tables']['13'] = dict(self.table, id=13)
        self.selection['selected_dispatch_data_sha256']['boom_batch_vtable13'] = 'c'*64
        self.symbols.add('boom_batch_vtable13')
        with self.assertRaises(ValueError):
            self.model()

    def test_renderer_checks_numeric_symbols_and_namespace(self):
        for key, value in [('method_uid', True), ('holder', 10), ('table_id', '11'),
                           ('declared_slot', 65536), ('access', 9)]:
            with self.subTest(field=key), self.assertRaises(ValueError):
                model = self.model()
                model['rows'][0][key] = value
                M.directory_assembly(model)
        for key in ('type_capacity', 'method_capacity', 'source_epoch', 'namespace_token'):
            with self.subTest(field=key), self.assertRaises(ValueError):
                M.directory_assembly(dict(self.model(), **{key: 0}))


if __name__ == '__main__':
    unittest.main()
