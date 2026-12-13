"""Source and selection boundaries for speculative virtual batches."""
from copy import deepcopy
import importlib.util
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from original_entry_dispatch_batch import ClassFile


path = Path(__file__).resolve().parents[1] / 'scripts' / 'original-ready-dispatch-batch.py'
spec = importlib.util.spec_from_file_location('ready_dispatch', path)
M = importlib.util.module_from_spec(spec)
spec.loader.exec_module(M)


class Source(ClassFile):
    handlers = ()

    def code(self, method):
        code = super().code(method)
        return dict(code, handlers=self.handlers) if code else None


class ReadyDispatch(unittest.TestCase):
    def setUp(self):
        base = Source('lib/Base', 0, [(1, 'run', '()V', 1, '2a b60001 b1'),
                                      (9, 'get', '()V', 1, 'b1')])
        base.refs[1] = dict(owner='lib/Base', name='get', descriptor='()V', interface=False)
        sub = Source('lib/sub/Child', 1, [(3, 'get', '()V', 1, 'b1')])
        native = Source('lib/Native', 2, [(4, 'get', '()V', 257, None)])
        other = Source('library/Other', 3, [(5, 'get', '()V', 1, 'b1')])
        self.files = {c.name: c for c in (base, sub, native, other)}
        self.classes = [c.cls for c in self.files.values()]
        label = 'boom_batch_call_0_1_182'
        site = dict(label=label, caller_class=0, caller_methods=[1], class_sha256=base.cls['origin']['sha256'],
                    constant=1, opcode=182, descriptor='()V', resolved_method=9, diagnostic=None,
                    dispatch=dict(symbolic_owner=0, resolved_owner=0, resolved_index=1, interface=False),
                    table=8)
        rows = [dict(receiver=i, target=t, error=0) for i, t in enumerate([9, 3, 4, 5, 3])]
        rows.append(dict(receiver=5, target=None, error=13))
        table = dict(id=8, interface=False, rows=rows, resolved_method=9, diagnostic=None, array_target=None)
        self.reader = SimpleNamespace(site=lambda key: site, table=lambda key: table)
        self.selection = dict(selected_methods={'1': base.selection(0)}, dispatch_rows_pruned=False,
                              selected_dispatch_sites={label: deepcopy(site)},
                              selected_dispatch_tables={'8': deepcopy(table)},
                              selected_classes=[dict(class_id=c['id'], source_sha256=c['origin']['sha256'])
                                                for c in self.classes],
                              unprovided_diagnostic_symbols=[f'boom_m{u}' for u in [3, 4, 5, 9]])
        target = M.B._method(self, base.cls, 1, self.selection['selected_methods'])[0]
        self.anchor = dict(M.B.discover_roots(self, self.selection, [target]), owner_id=0,
                           incoming_invocations=[dict(caller=1, PC=1, CP=1, label=label,
                               Code_SHA256=base.selection(0)['code_sha256'])],
                           receiver_pruning=False, direct_call_substitution=False, execution_inferred=False)

    def raw(self, cls):
        return self.files[cls['name']]

    def lookup(self, loader, name):
        if name in self.files and self.files[name].cls['origin']['loader'] == loader:
            return self.files[name].cls

    def scan(self, limit=32):
        with patch.object(M.V.I, '_cache', return_value=self.reader):
            return M.discover(self, self.selection, self.anchor, max_methods=limit)

    def test_multiple_receivers_one_request(self):
        before = deepcopy(self.selection)
        plan = self.scan()
        self.assertEqual([r['UID'] for r in plan['original_method_roots']], [9, 3])
        self.assertEqual(plan['witnesses'][1]['receivers'], [1, 4])
        self.assertEqual(plan['witnesses'][1]['PC'], 1)
        self.assertEqual(self.selection, before)
        self.assertFalse(plan['compiled'] or plan['executed'] or plan['execution_inferred'])

    def test_budget_retains_anchor(self):
        self.assertEqual([r['UID'] for r in self.scan(1)['witnesses']], [9])
        for limit in (True, 0, -1):
            with self.assertRaises(ValueError):
                self.scan(limit)

    def test_foreign_loader_and_handlers(self):
        sub = self.files['lib/sub/Child']
        sub.handlers = [1]
        self.assertEqual(len(self.scan()['witnesses']), 1)
        sub.handlers = []
        sub.cls['origin']['loader'] = 'platform'
        self.assertEqual(len(self.scan()['witnesses']), 1)

    def test_open_dependency(self):
        sub = self.files['lib/sub/Child']
        sub.bodies[0] = bytes.fromhex('b80001 b1')
        sub.refs[1] = dict(owner='lib/Missing', name='load', descriptor='()V', interface=False)
        self.assertEqual(len(self.scan()['witnesses']), 1)

    def test_cache_disagrees_on_error_row(self):
        self.selection['selected_dispatch_tables']['8']['rows'].pop()
        with self.assertRaises(ValueError):
            self.scan()

    def test_wrong_caller(self):
        self.files['lib/Base'].bodies[0] = bytes.fromhex('b1')
        with self.assertRaises(ValueError):
            self.scan()

    def test_wrong_override(self):
        self.files['lib/sub/Child'].methods[0]['name'] = 'put'
        with self.assertRaises(ValueError):
            self.scan()

    def test_wrong_class_state(self):
        self.selection['selected_classes'][1]['source_sha256'] = 'different'
        with self.assertRaises(ValueError):
            self.scan()

    def test_wrong_anchor(self):
        self.anchor['original_method_roots'][0]['Code_SHA256'] = 'different'
        with self.assertRaises(ValueError):
            self.scan()

    def test_absent_diagnostic(self):
        self.selection['unprovided_diagnostic_symbols'].remove('boom_m9')
        with self.assertRaises(ValueError):
            self.scan()


if __name__ == '__main__':
    unittest.main()
