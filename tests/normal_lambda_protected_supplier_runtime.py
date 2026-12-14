"""Portable checks for protected virtual dispatch and bound Supplier table updates."""
import importlib.util
from pathlib import Path
import struct
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import normal_lambda_protected_supplier_source as source


def load(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).resolve().parents[1] / 'scripts' / (name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


R = load('normal-lambda-protected-supplier-runtime')
B = load('normal-lambda-bound-supplier-tables')
T = R.T


class BoundDispatchTests(unittest.TestCase):
    def setUp(self):
        case = source.ProtectedSupplierTests()
        case.setUp()
        self.plan = case.plan
        self.declared = self.plan['implementation_member']
        self.target = dict(self.declared, owner='p/Child', class_id=4, method=10, access=4,
                           class_sha256='a' * 64, code_sha256='b' * 64)
        classes = [dict(case.host, id=i, name=name, superclass=parent, access=access)
                   for i, (name, parent, access) in enumerate([
                       ('java/lang/Object', None, 1), ('p/Other', 'java/lang/Object', 1),
                       ('p/Result', 'java/lang/Object', 1), ('p/Base', 'java/lang/Object', 0x421),
                       ('p/Child', 'p/Base', 1), ('p/Leaf', 'p/Child', 1)])]
        self.members = {3: self.declared, 4: self.target}
        self.sources = SimpleNamespace(
            classes=classes, lookup=lambda loader, name: next((c for c in classes if c['name'] == name), None),
            types={i: dict(ancestors=[3] if i > 3 else []) for i in range(6)},
            raw=lambda c: SimpleNamespace(name=c['name'], access=c['access'], parent=c['superclass'],
                                          methods=[self.members[c['id']]] if c['id'] in self.members else []))
        self.selected = dict(
            selected_methods={'10': dict(class_id=4, name='make', descriptor='()Lp/Result;',
                                         code_sha256='b' * 64, source_sha256='a' * 64)},
            selected_function_sha256={'boom_m10': '1' * 64, 'boom_m10_body': '2' * 64},
            unprovided_diagnostic_symbols=[])
        self.available = {'boom_t3', 'boom_batch_virtual_invoke', 'boom_m10', 'boom_m10_body'}

    def table(self, receivers=None):
        with patch.object(T.C, 'source_member', side_effect=lambda s, c, *args: self.members[c['id']]), \
                patch.object(T.F.F, 'reference_loader_constraints') as resolve:
            result = T.table(self.sources, self.declared, receivers or [3, 4, 5])
            for call in resolve.call_args_list:
                self.assertEqual(call.args[1:], (self.sources.classes[3], self.sources.classes[4], [], 'Lp/Result;'))
            return result

    def test_subclasses_and_runtime_ancestry_must_agree(self):
        host = self.sources.classes[3]
        self.assertEqual(T.hierarchy(self.sources, host), {3, 4, 5})
        self.sources.types[5]['ancestors'].clear()
        with self.assertRaises(ValueError):
            T.hierarchy(self.sources, host)

    def test_generated_interval_and_indirect_dependencies(self):
        prefix = dict(original_ranges=dict(types=6), generated=[])
        record = dict(type_id=6, class_mirror=dict(superclass=0), type=dict(ancestors=[0]))
        ns = dict(type_capacity=8, all_slots=[record], all_normal_additions=[], all_named_additions=[dict(record, type_id=7)])
        self.assertEqual(T.check_generated(prefix, ns, {3, 4, 5}), 2)
        for bad in ([], [record], [dict(record, type_id=7, type=dict(ancestors=[3]))],
                    [dict(record, type_id=7, class_mirror=dict(superclass=4))],
                    [dict(record, type_id=7, class_mirror=dict(superclass=6))]):
            with self.assertRaises(ValueError):
                T.check_generated(prefix, dict(ns, all_named_additions=bad), {3, 4, 5})

    def test_abstract_receiver_and_inherited_concrete_entry(self):
        table = self.table()
        self.assertEqual(table['rows'], [dict(receiver=3, target=None, error=14),
                                         dict(receiver=4, target=10, error=0),
                                         dict(receiver=5, target=10, error=0)])
        self.assertEqual(table['targets'], [self.target])
        route = R.selected_route(self.plan, table, self.selected, self.available)
        self.assertEqual(route['label'], 'boom_handle_invoke_9_0')
        self.assertFalse(route['direct_declaration_body'] or route['receiver_pruning'])

    def test_reabstracted_leaf_never_calls_inherited_body(self):
        self.members[5] = dict(self.target, class_id=5, method=11, access=0x401, code_sha256=None)
        self.assertEqual(self.table()['rows'][-1], dict(receiver=5, target=None, error=14))

    def test_independent_reader_rejects_a_different_boxing_call(self):
        case = source.ProtectedSupplierTests()
        case.setUp()
        plan = case.long_plan()
        data = R.F.generated_class(plan)
        self.assertTrue(R.semantics(data, plan)['independent_generated_Class_semantics'])
        self.assertEqual(data.count(b'valueOf'), 1)
        with self.assertRaises(ValueError):
            R.semantics(data.replace(b'valueOf', b'otherFn'), plan)

    def test_inherited_long_result_and_override_need_all_three_original_bodies(self):
        case = source.ProtectedSupplierTests()
        case.setUp()
        plan = case.long_plan(concrete=True)
        host = plan['implementation_member']
        child = dict(self.target, descriptor='()J')
        self.members.update({3: host, 4: child})
        with patch.object(T.C, 'source_member', side_effect=lambda s, c, *args: self.members[c['id']]), \
                patch.object(T.F.F, 'reference_loader_constraints'):
            table = T.table(self.sources, host, [3, 4, 5])
        self.assertEqual([row['target'] for row in table['rows']], [9, 10, 10])
        box = plan['boxing_member']
        self.selected['selected_classes'] = [dict(name=box['owner'], class_id=6, diagnostic=None,
                                                  source_sha256=box['class_sha256'])]
        for m in (host, child, box):
            self.selected['selected_methods'][str(m['method'])] = dict(
                class_id=m['class_id'], name=m['name'], descriptor=m['descriptor'],
                source_sha256=m['class_sha256'], code_sha256=m['code_sha256'])
            for symbol in (f"boom_m{m['method']}", f"boom_m{m['method']}_body"):
                self.selected['selected_function_sha256'][symbol] = 'c' * 64
                self.available.add(symbol)
        self.available.update({'boom_class6', 'boom_class_ensure32'})
        route = R.selected_route(plan, table, self.selected, self.available)
        self.assertFalse(route['direct_declaration_body'])
        for symbol in self.available:
            with self.assertRaises(ValueError):
                R.selected_route(plan, table, self.selected, self.available - {symbol})

    def test_invalid_receivers_and_nonvirtual_methods(self):
        for receivers in ([3], [5, 4], [4, 4]):
            with self.assertRaises(ValueError):
                self.table(receivers)
        for access in (2, 8, 0x104, 0x404):
            self.members[4] = dict(self.target, access=access)
            with self.assertRaises(ValueError):
                self.table()

    def test_every_entry_and_body_must_be_available(self):
        table = self.table()
        for symbol in self.available:
            with self.assertRaises(ValueError):
                R.selected_route(self.plan, table, self.selected, self.available - {symbol})
        for bad in (dict(self.selected, unprovided_diagnostic_symbols=['boom_m10']),
                    dict(self.selected, selected_function_sha256={'boom_m10': '1' * 64}),
                    dict(self.selected, selected_methods={})):
            with self.assertRaises(ValueError):
                R.selected_route(self.plan, table, bad, self.available)

    def test_abstract_identity_and_table_guards(self):
        table = self.table()
        for bad in (dict(table, invocation='boom_m9'), dict(table, array_error=0),
                    dict(table, rows=table['rows'][::-1]), dict(table, targets=[self.declared]),
                    dict(table, targets=[dict(self.target, descriptor='()V')])):
            with self.assertRaises(ValueError):
                R.selected_route(self.plan, bad, self.selected, self.available)


class SupplierTableTests(unittest.TestCase):
    def setUp(self):
        ids = [31, 32]
        self.records = [dict(type_id=i, object_constructor=dict(class_id=0),
                             contract=dict(host=dict(class_id=3), constant=i + 1,
                                           interface=dict(name=R.F.SUPPLIER, class_id=2)),
                             methods=[{}, {}, dict(class_id=i, name='get', descriptor=R.F.GET, id=i + 50)])
                        for i in ids]
        self.normal = dict(per_record={str(i): dict(host_type_id=3, interface_type_id=2, SAM_original_UID=7)
                                       for i in ids})
        self.inherited = [dict(type_id=i, host=3, CP=i + 1, resolved_UID=8, entry='boom_m8',
                               normal_entry_not_body=True, selected_target=dict(holder=0, UID=8),
                               selection=dict(kind='original-Object-superclass')) for i in ids]
        tables = [dict(id=i, resolved_method=i, interface=i == 7) for i in (7, 8)]
        self.selection = dict(selected_dispatch_tables={str(t['id']): t for t in tables})
        self.changes = [dict(row, old_rows=1, new_rows=3, appended_receiver_types=ids) for row in tables]

        def asm(t, extra):
            body = (f'\nboom_batch_vtable{t} DWORD 056445350h,1,{1 + len(extra)},0\n'
                    f' QWORD OFFSET boom_batch_vrows{t},0\n QWORD 0\nboom_batch_vrows{t} LABEL BYTE\n'
                    ' DWORD 2,0\n QWORD OFFSET boom_m11\n')
            return body + ''.join(f' DWORD {i},0\n QWORD OFFSET boom_m{i + 50 if t == 7 else 8}\n' for i in extra)
        self.before = asm(7, []) + asm(8, [])
        self.after = asm(7, ids) + asm(8, ids)

    def project(self):
        return B.project(self.records, self.normal, self.changes, self.inherited,
                         self.selection, self.before, self.after)

    def test_interface_and_object_entries(self):
        self.assertEqual([[r['target'] for r in t['appended']] for t in self.project()['tables']],
                         [[81, 82], [8, 8]])
        self.inherited.pop()
        with self.assertRaises(ValueError):
            self.project()

    def test_every_prefix_and_target_is_checked(self):
        original = self.after
        for old, new in [('boom_m81', 'boom_m82'), ('boom_m11', 'boom_m12'), (' DWORD 32,0', ' DWORD 32,14')]:
            self.after = original.replace(old, new, 1)
            with self.assertRaises(ValueError):
                self.project()

    def test_reject_missing_interface_and_changed_host(self):
        changes = self.changes
        self.changes = changes[1:]
        with self.assertRaises(ValueError):
            self.project()
        self.changes = changes
        self.records[1]['contract']['host']['class_id'] += 1
        with self.assertRaises(ValueError):
            self.project()

    def test_linked_data_and_every_generated_row(self):
        plan = self.project()
        data = bytearray(512)
        base = 0x140000000
        symbols = dict(boom_batch_vtable7=64, boom_batch_vtable8=160, boom_m81=400, boom_m82=416, boom_m8=432)
        image = SimpleNamespace(base=base, at=lambda p, n: data[p:p+n],
                                virtual_section=lambda p, n: dict(flags=0x20000000 if p >= 400 else 0x40000000))
        for start, targets in [(64, [400, 416]), (160, [432, 432])]:
            struct.pack_into('<4IQ', data, start, 0x56445350, 1, 3, 0, base + start + 40)
            for offset, target in enumerate(targets):
                struct.pack_into('<2IQ', data, start + 56 + offset * 16, 31 + offset, 0, base + target)
        self.assertEqual(len(B.verify(image, symbols, plan)), 4)
        for start in (64, 160):
            for offset in (0, 8, 16, 56, 60, 64, 72, 76, 80):
                data[start + offset] ^= 1
                with self.assertRaises(ValueError):
                    B.verify(image, symbols, plan)
                data[start + offset] ^= 1
        with self.assertRaises(ValueError):
            B.verify(image, dict(symbols, boom_m81=160), plan)


if __name__ == '__main__':
    unittest.main()
