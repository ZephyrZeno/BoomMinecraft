"""Provider discovery from original virtual call sites with overlapping receiver sets."""
from copy import deepcopy
import hashlib
import importlib.util
from pathlib import Path
import unittest


path = Path(__file__).resolve().parents[1] / 'scripts/original-entry-dispatch-batch.py'
spec = importlib.util.spec_from_file_location('provider_discovery', path)
M = importlib.util.module_from_spec(spec)
spec.loader.exec_module(M)


class ClassFile:
    access = 1

    def __init__(self, name, index, methods):
        self.name = name
        self.cls = dict(name=name, access=1, id=index, method_ids=[r[0] for r in methods],
                        origin=dict(loader='bootstrap', sha256=hashlib.sha256(name.encode()).hexdigest()))
        self.methods = [dict(name=name, descriptor=desc, access=access)
                        for _, name, desc, access, _ in methods]
        self.bodies = [bytes.fromhex(r[-1]) if r[-1] is not None else None for r in methods]
        self.refs = {}

    def member(self, index):
        return self.refs[index]

    def code(self, method):
        data = self.bodies[self.methods.index(method)]
        return None if data is None else dict(bytes=data)

    def selection(self, slot):
        method = self.methods[slot]
        return dict(class_id=self.cls['id'], name=method['name'], descriptor=method['descriptor'],
                    code_sha256=hashlib.sha256(self.bodies[slot]).hexdigest(),
                    source_sha256=self.cls['origin']['sha256'])


class ProviderBatch(unittest.TestCase):
    def lookup(self, loader, name):
        return self.files[name].cls if loader == 'bootstrap' and name in self.files else None

    def raw(self, cls):
        return self.files[cls['name']]

    def setUp(self):
        delegate = ClassFile('D', 1, [(11, 'send', '(LA;)V', 9, '2a b60001 b1'),
                                      (12, 'send', '(LA;I)V', 9, '2a 1b b60002 b1'),
                                      (13, 'finish', '(LA;)V', 9, '2a b60003 b1')])
        api = ClassFile('A', 2, [(21, 'put', '()V', 1025, None), (22, 'put', '(I)V', 1025, None),
                                 (23, 'finish', '()V', 1025, None)])
        impl = ClassFile('B', 3, [(31, 'put', '()V', 1, 'b80004 b1'),
                                  (32, 'put', '(I)V', 1, 'b80004 b1'),
                                  (33, 'finish', '()V', 1, 'b1'), (34, 'helper', '()V', 10, 'b1')])
        self.files = {c.name: c for c in (delegate, api, impl)}
        impl.refs[4] = dict(owner='B', name='helper', descriptor='()V', interface=False)
        self.sites, self.tables = {}, {}
        selected = {}
        for n, method in enumerate(api.methods, 1):
            selected[str(10 + n)] = delegate.selection(n - 1)
            delegate.refs[n] = dict(owner='A', name=method['name'], descriptor=method['descriptor'],
                                    interface=False)
            label = f'boom_batch_call_1_{n}_182'
            self.sites[label] = dict(label=label, caller_class=1, caller_methods=[10 + n],
                opcode=182, class_sha256=delegate.cls['origin']['sha256'], table=n, constant=n,
                descriptor=method['descriptor'], resolved_method=20 + n,
                dispatch=dict(symbolic_owner=2, resolved_owner=2, resolved_index=n - 1, interface=False))
            rows = [dict(receiver=i, target=30 + n, error=0) for i in (3, 4)]
            rows.append(dict(receiver=5, target=50 + n, error=0))
            self.tables[str(n)] = dict(id=n, resolved_method=20 + n, interface=False, rows=rows)
        self.selection = dict(selected_methods=selected, dispatch_rows_pruned=False,
                              selected_dispatch_sites=self.sites, selected_dispatch_tables=self.tables)
        caller, raw, code = M.CALLS._method(self, delegate.cls, 0, selected)
        op = next(op for op in M.CALLS.IR.stream(code['bytes']) if op['pc'] == 1)
        self.stop = dict(verified=True, next_is_original_Java_Code_gap=True,
                         original_Context=dict(UID=11, PC=1), diagnostic=dict(canonical_symbol='boom_m31'),
                         caller=dict(original=caller, operation=op, member=raw.member(1)),
                         target=M.CALLS._method(self, impl.cls, 0, selected)[0])

    def scan(self, **kwargs):
        return M.discover(self, self.selection, self.stop, **kwargs)

    def ids(self, **kwargs):
        return [r['UID'] for r in self.scan(**kwargs)['original_method_roots']]

    def test_shared_direct_call_and_unchanged_tables(self):
        before = deepcopy(self.selection)
        result = self.scan(related_names=['finish'])
        self.assertEqual([r['UID'] for r in result['original_method_roots']], [31, 32, 33, 34])
        self.assertEqual([r['target'] for r in result['calls']], [34, 34])
        self.assertEqual([r['receivers'] for r in result['dispatch_sources']], [[3, 4]] * 3)
        self.assertEqual(self.selection, before)
        self.assertFalse(any(result[k] for k in ('compiled', 'linked', 'executed', 'full_game_ready')))

    def test_only_overloads_by_default(self):
        self.assertEqual(self.ids(), [31, 32, 34])

    def test_limited_batch(self):
        self.assertEqual(self.scan(max_methods=1)['deferred_UIDs'], [32, 34])
        with self.assertRaises(ValueError):
            self.scan(max_methods=True)

    def test_disjoint_receivers(self):
        self.tables['2']['rows'] = [dict(receiver=6, target=32, error=0)]
        self.assertEqual(self.ids(), [31, 34])

    def test_selected_sibling(self):
        self.selection['selected_methods']['32'] = self.files['B'].selection(1)
        self.assertEqual(self.ids(), [31, 34])

    def test_pruned_inventory(self):
        self.selection['dispatch_rows_pruned'] = True
        with self.assertRaises(ValueError):
            self.scan()

    def test_wrong_observed_location(self):
        self.stop['original_Context']['PC'] = 2
        with self.assertRaises(ValueError):
            self.scan()

    def test_wrong_observed_code(self):
        self.stop['target']['Code_SHA256'] = '0' * 64
        with self.assertRaises(ValueError):
            self.scan()

    def test_wrong_observed_target(self):
        self.stop['diagnostic']['canonical_symbol'] = 'boom_m32'
        with self.assertRaises(ValueError):
            self.scan()

    def test_unrelated_caller(self):
        self.sites['boom_batch_call_1_2_182']['caller_methods'] = [11]
        with self.assertRaises(ValueError):
            self.scan()

    def test_duplicate_receiver(self):
        rows = self.tables['2']['rows']
        rows.append(deepcopy(rows[0]))
        with self.assertRaises(ValueError):
            self.scan()

    def test_table_resolution_mismatch(self):
        self.tables['2']['resolved_method'] = 21
        with self.assertRaises(ValueError):
            self.scan()

    def test_wrong_declared_slot(self):
        self.sites['boom_batch_call_1_2_182']['dispatch']['resolved_index'] = 0
        with self.assertRaises(ValueError):
            self.scan()

    def test_wrong_overload_target(self):
        self.tables['2']['rows'][0]['target'] = 31
        with self.assertRaises(ValueError):
            self.scan()

    def test_missing_observed_receiver(self):
        self.tables['1']['rows'] = [dict(receiver=5, target=51, error=0)]
        with self.assertRaises(ValueError):
            self.scan()

    def test_receiver_error_with_target(self):
        self.tables['2']['rows'][0]['error'] = 13
        with self.assertRaises(ValueError):
            self.scan()

    def test_no_implicit_string_iteration(self):
        with self.assertRaises(ValueError):
            self.scan(related_names='finish')


if __name__ == '__main__':
    unittest.main()
