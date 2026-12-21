"""Verify that missing class initializers never become ready via a dispatch table."""
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import unittest


spec = spec_from_file_location('virtual_boundary', Path(__file__).resolve().parents[1]
                               / 'scripts/original-virtual-class-boundary.py')
M = module_from_spec(spec)
spec.loader.exec_module(M)


class VirtualBoundary(unittest.TestCase):
    def setUp(self):
        def request(uid):
            return dict(method_id=uid, class_id=uid + 10, class_sha256='b' * 64,
                        code_sha256='c' * 64, name='size', descriptor='()I')

        def root(uid):
            return dict(UID=uid, ClassID=uid + 10, Class='Example', origin=dict(sha256='b' * 64),
                        Code_SHA256='c' * 64, access=1, name='size', descriptor='()I')

        self.edge = dict(UID=2, table=3, site='invoke', caller=1, PC=5,
                         receivers=[12, 13], status='request')
        self.request = dict(verified=True, dispatch_rows_pruned=False, deferred_UIDs=[],
                            compiler_requests=[request(1), request(2)], direct_method_ids=[1],
                            original_method_roots=[root(1), root(2)], additional_virtual_ids=[2],
                            dispatch_sources=[self.edge], calls=[dict(caller=1, kind='virtual', target=4)])
        self.previous = dict(dispatch_rows_pruned=False, selected_methods={},
                             selected_classes=[dict(class_id=11, source_sha256='b' * 64)],
                             unprovided_diagnostic_symbols=['boom_m2'], selected_function_sha256={})
        self.table = dict(id=3, diagnostic=None, array_target=None,
                          rows=[dict(receiver=i, target=2, error=0) for i in (12, 13)])
        self.adapters = dict(positions=[dict(caller=1, PC=5, label='invoke')],
                             additions=dict(selected_dispatch_sites={'invoke': dict(table=3, diagnostic=None)},
                                            selected_dispatch_tables={'3': self.table}),
                             dispatch_data=dict(imports=['boom_m2'], receiver_pruning=False))
        self.state = dict(class_id=12, name='Example', source_sha256='b' * 64, diagnostic=None,
                          initializer=dict(method=22, assembly_emitted=True))

    def project(self):
        return M.project(self.request, self.previous, self.adapters, [self.state])

    def reject(self):
        with self.assertRaises(ValueError):
            self.project()

    def test_retains_all_receivers_and_original_diagnostic(self):
        result = self.project()
        self.assertEqual(result['methods'], [1])
        self.assertEqual(result['pending'], [dict(UID=2, label='boom_m2', class_id=12, initializer=22)])
        self.assertEqual(result['receivers'], [self.edge])
        self.assertEqual([r['receiver'] for r in self.table['rows']], [12, 13])
        self.assertFalse(result['executed'] or result['dispatch_rows_pruned'])

    def test_direct_dependency(self):
        self.request['calls'][0].update(kind='original-code', target=2)
        self.reject()

    def test_direct_root(self):
        self.request['direct_method_ids'].append(2)
        self.reject()

    def test_pending_caller(self):
        self.adapters['positions'][0]['caller'] = 2
        self.reject()

    def test_unknown_receiver(self):
        self.table['rows'][1]['receiver'] = 23
        self.reject()

    def test_duplicate_receiver(self):
        self.table['rows'][1]['receiver'] = 12
        self.reject()

    def test_wrong_pc(self):
        self.edge['PC'] = 6
        self.reject()

    def test_array_target(self):
        self.table['array_target'] = 2
        self.reject()

    def test_error_row(self):
        self.table['rows'][0]['error'] = 1
        self.reject()

    def test_diagnostic_not_available(self):
        self.previous['unprovided_diagnostic_symbols'].clear()
        self.reject()

    def test_selected_body(self):
        self.previous['selected_methods']['2'] = {}
        self.reject()

    def test_unrelated_class(self):
        self.state['source_sha256'] = 'd' * 64
        self.reject()

    def test_no_initializer(self):
        self.state['initializer'] = None
        self.reject()

    def test_other_code(self):
        self.request['original_method_roots'][1]['Code_SHA256'] = 'a' * 64
        self.reject()

    def test_static_method(self):
        self.request['original_method_roots'][1]['access'] |= 8
        self.reject()

    def test_pruned_table(self):
        self.adapters['dispatch_data']['receiver_pruning'] = True
        self.reject()


if __name__ == '__main__':
    unittest.main()
