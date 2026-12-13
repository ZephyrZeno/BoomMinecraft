"""Resolve the class-state producer independently of the last Java method."""
import hashlib
import importlib.util
from pathlib import Path
from types import SimpleNamespace
import unittest


path = Path(__file__).resolve().parents[1] / 'scripts/original-initializer-stop-source.py'
spec = importlib.util.spec_from_file_location('initializer_stop_test', path)
M = importlib.util.module_from_spec(spec)
spec.loader.exec_module(M)


class ActualStop(unittest.TestCase):
    def setUp(self):
        stub = ('PUBLIC boom_batch_initialize_2\nboom_batch_initialize_2 PROC\n'
                ' lea rdx,boom_diagnostic_row7\n lea r8,boom_diagnostic_pool\n'
                ' jmp boom_diagnostic_stop_context\nboom_batch_initialize_2 ENDP\n')
        self.text = 'boom_diagnostic_row7 DWORD 7,5,2,0,0,0\n QWORD 0,0,0\n' + stub
        self.owner = dict(role='remaining-original-diagnostics', assembly='source', object='object')
        self.build = dict(verified=True, objects=['object'])
        self.obs = dict(verified=True, actual_build='build', actual_PE='pe', original_Context=dict(kind=0xb001,
                        UID=123, PC=45), execution='run', first_diagnostic_row=7)
        self.diag = dict(row=7, DWORDs=[7, 5, 2, 0, 0, 0], canonical_symbol='boom_batch_initialize_2',
                         canonical_stop=stub, actual_owner=self.owner.copy(), pointers='0,0,0')
        self.stop = dict(self.obs, actual_execution='run', diagnostic=self.diag)

    def target(self):
        return M.target(self.stop, self.obs, self.build, self.owner, self.text)

    def test_uses_class_in_diagnostic(self):
        self.assertEqual(self.target(), 2)

    def test_different_execution(self):
        self.stop['actual_execution'] = 'other'
        with self.assertRaises(ValueError):
            self.target()

    def test_actual_row_with_wrong_kind(self):
        self.diag['DWORDs'][1] = 3
        self.text = self.text.replace('7,5,2', '7,3,2')
        with self.assertRaises(ValueError):
            self.target()

    def test_ambiguous_owner(self):
        self.build['objects'].append('object')
        with self.assertRaises(ValueError):
            self.target()

    def test_replaced_or_duplicate_stub(self):
        text = self.text
        for body in (text.replace('boom_diagnostic_row7\n', 'boom_diagnostic_row8\n'),
                     text + self.diag['canonical_stop'], text.replace('7,5,2', '7,5,1')):
            self.text = body
            with self.assertRaises(ValueError):
                self.target()


class Requests(unittest.TestCase):
    def setUp(self):
        classes, raw, self.states = [], [], {}
        digest = hashlib.sha256(b'\xb1').hexdigest()
        for i in range(3):
            name = 'sample/T' + str(i)
            origin = dict(loader='bootstrap', sha256=str(i) * 64)
            classes.append(dict(id=i, name=name, access=1, origin=origin, method_ids=[i * 3 + j for j in range(3)]))
            methods = [dict(name=n, descriptor='()V', access=f)
                       for n, f in [('<clinit>', 8), ('work', 1), ('nativeWork', 0x101)]]
            raw.append(SimpleNamespace(name=name, access=1, methods=methods, interfaces=[], fields=[],
                                       parent=classes[i - 1]['name'] if i else '',
                                       code=lambda m: None if m['access'] & 0x100 else dict(bytes=b'\xb1')))
            self.states[i] = dict(class_id=i, name=name, access=1, fields=[], source_sha256=origin['sha256'],
                                  initializer=dict(method=i * 3, code_sha256=digest), diagnostic=None,
                                  dependencies=[i - 1] if i else [])
        self.sources = SimpleNamespace(classes=classes, raw=lambda cls: raw[cls['id']],
                                       lookup=lambda loader, name: next(cls for cls in classes if cls['name'] == name))
        self.selected = dict(selected_classes=[dict(class_id=0)], selected_methods={'4': {}})

    def plan(self):
        return M.requests(self.sources, self.selected, self.states, 2)

    def test_parent_order_and_method_filter(self):
        p = self.plan()
        self.assertEqual(p['new_class_order'], [1, 2])
        self.assertEqual(p['original_initializers'], [3, 6])
        self.assertEqual(p['retained_dependencies'], [0])
        self.assertEqual([r['method_id'] for r in p['requests']], [3, 6, 7])
        self.assertEqual([r['method_id'] for r in p['declarations_without_Code']], [5, 8])
        self.assertFalse(p['runtime_admission_complete'] or p['linked'] or p['executed'])

    def test_selected_class(self):
        self.selected['selected_classes'].append(dict(class_id=2))
        with self.assertRaises(ValueError):
            self.plan()

    def test_selected_initializer(self):
        self.selected['selected_methods']['6'] = {}
        with self.assertRaises(ValueError):
            self.plan()

    def remove_initializer(self, cid):
        cls = self.sources.classes[cid]
        self.sources.raw(cls).methods.pop(0)
        cls['method_ids'].pop(0)
        self.states[cid]['initializer'] = None

    def test_no_initializer_still_requires_parent(self):
        self.remove_initializer(2)
        plan = self.plan()
        self.assertEqual(plan['new_class_order'], [1, 2])
        self.assertEqual(plan['original_initializers'], [3])
        self.assertEqual([row['method_id'] for row in plan['requests']], [3, 7])

    def test_no_class_in_chain_declares_an_initializer(self):
        self.remove_initializer(1)
        self.remove_initializer(2)
        plan = self.plan()
        self.assertEqual(plan['original_initializers'], [])
        self.assertEqual([row['method_id'] for row in plan['requests']], [7])
        self.assertEqual(plan['retained_dependencies'], [0])
        self.assertFalse(plan['runtime_admission_complete'])

    def test_missing_parent_initializer_cannot_be_skipped(self):
        self.remove_initializer(2)
        self.selected['selected_methods']['3'] = {}
        with self.assertRaises(ValueError):
            self.plan()

    def test_metadata_cannot_hide_a_declared_initializer(self):
        self.states[2]['initializer'] = None
        with self.assertRaises(ValueError):
            self.plan()

    def test_unresolved_dependency(self):
        del self.states[1]
        with self.assertRaises(ValueError):
            self.plan()

    def test_unknown_dependency_order(self):
        self.states[2]['dependencies'] = []
        with self.assertRaises(ValueError):
            self.plan()

    def test_stale_initializer(self):
        self.states[1]['initializer']['code_sha256'] = '0' * 64
        with self.assertRaises(ValueError):
            self.plan()


if __name__ == '__main__':
    unittest.main()
