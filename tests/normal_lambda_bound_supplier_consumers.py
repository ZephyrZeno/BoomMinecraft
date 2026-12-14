"""Check class identity and linked dispatch for more than one captured Supplier."""
from copy import deepcopy
import hashlib
import importlib.util
from pathlib import Path
import struct
import unittest
from unittest.mock import patch

import normal_lambda_protected_supplier_source as source


def load(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).resolve().parents[1] / 'scripts' / (name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


C = load('normal-lambda-bound-supplier-consumers')
L = load('normal-lambda-bound-supplier-linked')


def record(index):
    case = source.ProtectedSupplierTests()
    case.setUp()
    plan = deepcopy(case.plan)
    plan['interface']['class_id'] = 2
    plan['constant'] += index
    plan['generated_name'] = 'p/Base$$BoomNormalLambda$' + format(plan['constant'], '04x')
    plan['binding_label'] = 'boom_batch_call_3_' + str(plan['constant']) + '_186'
    layout = C.M.capture_layout(plan)
    layout['fields'][0]['id'] = 20 + index
    cid = 5 + index
    methods = [dict(class_id=cid, id=30 + 3 * index + offset, name=name, descriptor=desc)
               for offset, (name, desc) in enumerate([('<init>', '(Lp/Base;)V'), ('$capture', plan['factory_descriptor']),
                                                      ('get', plan['sam_descriptor'])])]
    return dict(contract=plan, type_id=cid, layout=layout, methods=methods, object_constructor=dict(class_id=1))


class Consumers(unittest.TestCase):
    def test_join_receiver_tail_preserves_original_prefix_and_other_tables(self):
        table = dict(id=90, resolved_method=70, array_target=None, array_error=13,
                     rows=[dict(receiver=1, target=2, error=0)])
        text = L.B.S.table_prefix(L.B.writer.table_source(table), 90, 1)
        change = dict(id=90, method=70, old_rows=1, new_rows=3,
                      prefix_sha256=hashlib.sha256(text.encode()).hexdigest(),
                      appended=[dict(receiver=5, target=32), dict(receiver=6, target=35)])
        plan = dict(receivers=[5, 6], tables=[change, dict(change, id=91)])
        original = {'90': table, '92': dict(table, id=92)}
        before = deepcopy(original)
        result = L.B.extend_original_tables(original, plan)
        self.assertEqual(original, before)
        self.assertEqual(result.keys(), original.keys())
        self.assertEqual(result['92'], original['92'])
        self.assertEqual(result['90']['rows'], table['rows'] + [
            dict(receiver=5, target=32, error=0), dict(receiver=6, target=35, error=0)])
        with self.assertRaises(ValueError):
            L.B.extend_original_tables(result, plan)
        for row, changes in [(table['rows'][0], dict(target=9)), (table, dict(array_error=0)),
                             (change, dict(method=11)), (change, dict(new_rows=4)),
                             (change['appended'][1], dict(receiver=5)),
                             (change['appended'][0], dict(target=None)),
                             (plan, dict(tables=[change, change]))]:
            with patch.dict(row, changes), self.assertRaises(ValueError):
                L.B.extend_original_tables(original, plan)

    def setUp(self):
        self.rows = [record(0), record(1)]
        self.old = dict(type_capacity=5, field_capacity=20, method_capacity=30)
        self.new = dict(old_type_capacity=5, old_field_capacity=20, old_method_capacity=30, type_capacity=7,
                        field_capacity=22, method_capacity=36, new_capture_fields=2, new_reference_fields=2,
                        new_scalar_fields=0, new_normal_additions=self.rows)
        self.facts = dict(host_type_id=3, interface_type_id=2, type_ids={'Lp/Base;': 3, 'Ljava/lang/Object;': 1})
        self.proof = dict(per_record={'5': self.facts, '6': deepcopy(self.facts)})

    def test_complete_class_method_and_capture_intervals(self):
        self.assertEqual(C.check_tail(self.rows, self.old, self.new), [5, 6])
        for key in self.new.keys() - {'new_normal_additions'}:
            with self.subTest(key=key), self.assertRaises(ValueError):
                C.check_tail(self.rows, self.old, dict(self.new, **{key: self.new[key] + 1}))
        for incomplete in ([], self.rows[1:], self.rows[::-1], self.rows * 2):
            with self.assertRaises(ValueError):
                C.check_tail(incomplete, self.old, self.new)

    def test_class_files_and_prior_ledger_are_independently_required(self):
        with patch.object(C.M, '_source_domain'), patch.object(C.M, 'validate_lineage') as lineage, \
                patch.object(C.M, '_validate_records', return_value=(7, 36, 22)) as validate:
            self.assertEqual(C.check_archive_tail(None, {}, self.old, self.new), [5, 6])
            lineage.assert_called_once_with({}, self.old, self.new)
            validate.assert_called_once_with(None, self.rows, self.old)
            validate.return_value = (7, 36, 21)
            with self.assertRaises(ValueError):
                C.check_archive_tail(None, {}, self.old, self.new)
        self.assertIs(C.Q.qualify.__globals__['M'], C.M)
        self.assertIs(C.members.__globals__['check_archive_tail'], C.check_archive_tail)

    def test_reject_reused_identity_or_member(self):
        g = self.rows[1]
        other = self.rows[0]
        for row, changes in [(g['contract'], dict(binding_label=other['contract']['binding_label'])),
                             (g['methods'][0], dict(id=30)), (g['methods'][1], dict(class_id=5)),
                             (g['methods'][2], dict(descriptor='()V')),
                             (g['layout']['fields'][0], dict(id=20)),
                             (g['layout']['fields'][0], dict(reference=False)),
                             (g['layout']['fields'][0], dict(descriptor='Lp/Other;'))]:
            with patch.dict(row, changes), self.assertRaises(ValueError):
                C.check_tail(self.rows, self.old, self.new)

    def test_boxed_result_adds_exactly_the_bootstrap_long_binding(self):
        case = source.ProtectedSupplierTests()
        case.setUp()
        row = deepcopy(self.rows[0])
        plan = row['contract'] = case.long_plan()
        plan['interface']['class_id'] = 2
        plan['boxing_member']['class_id'] = 4
        names = {'p/Base': 3, 'java/lang/Object': 1, 'java/util/function/Supplier': 2,
                 plan['generated_name']: row['type_id']}
        bindings = dict(names, **{'java/lang/Long': 4})
        with self.assertRaises(ValueError):
            C.check_bindings(row, bindings, self.proof)
        self.facts['type_ids']['Ljava/lang/Long;'] = 4
        self.assertEqual(C.check_bindings(row, bindings, self.proof), bindings)
        for wrong in [names, dict(bindings, **{'java/lang/Long': 3}),
                      dict(bindings, **{'java/lang/Integer': 4})]:
            with self.subTest(bindings=wrong), self.assertRaises(ValueError):
                C.check_bindings(row, wrong, self.proof)
        with self.assertRaises(ValueError):
            C.check_bindings(self.rows[0], bindings, self.proof)

    def test_class_constant_pool_and_mirror_owners(self):
        for row in self.rows:
            bindings = {'p/Base': 3, 'java/lang/Object': 1, 'java/util/function/Supplier': 2,
                        row['contract']['generated_name']: row['type_id']}
            self.assertEqual(C.check_bindings(row, bindings, self.proof), bindings)
            for name in [*bindings, 'p/Unexpected']:
                with self.assertRaises(ValueError):
                    C.check_bindings(row, dict(bindings, **{name: 9}), self.proof)
            facts = self.proof['per_record'][str(row['type_id'])]
            for key in ('Lp/Base;', 'Ljava/lang/Object;'):
                with patch.dict(facts['type_ids'], {key: 4}), self.assertRaises(ValueError):
                    C.check_bindings(row, bindings, self.proof)


class Image:
    base = 0x140000000

    def __init__(self):
        self.data = bytearray(2048)

    def virtual_section(self, at, size):
        if not 0 < at <= len(self.data) - size:
            raise ValueError('Outside section')
        return dict(flags=0x20000000 if at >= 1536 else 0x40000000)

    def at(self, at, n):
        self.virtual_section(at, n)
        return self.data[at:at+n]


class NativeRows(unittest.TestCase):
    def setUp(self):
        self.image = image = Image()
        self.symbols = dict(boom_handle_vtable_9_0=64, boom_t3=192, boom_m19=1552,
                            boom_layout5=208, boom_batch_field_record20=248, boom_batch_field_records=320,
                            boom_class5=512, boom_lambda_failure_root5=600)
        self.table = dict(member=dict(class_id=3), label='boom_handle_vtable_9_0', targets=[dict(method=19)],
                          rows=[dict(receiver=3, error=14, target=None), dict(receiver=4, error=0, target=19)])
        self.row = dict(receiver=5, field=20)
        base = image.base
        struct.pack_into('<4I2Q2I', image.data, 64, 0x56445350, 1, 2, 0, base + 104, 0, 13, 0)
        struct.pack_into('<2IQ2IQ2Q', image.data, 104, 3, 14, 0, 4, 0, base + 1552, base + 192, base + 192)
        struct.pack_into('<IIQII', image.data, 208, 0x4f424a43, 2, 8, 1, 1)
        struct.pack_into('<6IQ2I', image.data, 248, 0x464d4150, 1, 1, 8, 1, 0, base + 280, 5, 0)
        struct.pack_into('<Q', image.data, 480, base + 248)
        struct.pack_into('<4IQ2I4Q', image.data, 512, 0x434c4153, 2, 0, 0, base + 1536, 5, 0, 0, 0, 0, base + 600)

    def test_abstract_and_concrete_receivers_and_owner_constraints(self):
        self.assertEqual(L.verify_virtual(self.image, self.symbols, self.table),
                         dict(start=64, size=88, rows=2, targets=1))
        for offset in range(64, 152):
            self.image.data[offset] ^= 1
            with self.subTest(offset=offset), self.assertRaises(ValueError):
                L.verify_virtual(self.image, self.symbols, self.table)
            self.image.data[offset] ^= 1

    def test_capture_address_and_failure_root(self):
        self.assertEqual(L.verify_layout(self.image, self.symbols, self.row),
                         dict(layout=208, field=248, slot=480, descriptor=512))
        for offset in (208, 216, 224, 248, 252, 264, 272, 280, 284, 480, 512, 520, 536, 544, 568):
            self.image.data[offset] ^= 1
            with self.assertRaises(ValueError):
                L.verify_layout(self.image, self.symbols, self.row)
            self.image.data[offset] ^= 1
        struct.pack_into('<Q', self.image.data, 528, self.image.base + 192)
        with self.assertRaises(ValueError):
            L.verify_layout(self.image, self.symbols, self.row)

    def test_reject_missing_targets_or_permuted_receivers(self):
        for change in (dict(targets=[]), dict(targets=[dict(method=13)]), dict(rows=self.table['rows'][::-1])):
            with self.assertRaises(ValueError):
                L.verify_virtual(self.image, self.symbols, dict(self.table, **change))

    def test_projection_keeps_host_and_interface_distinct(self):
        g = record(0)
        table = dict(self.table, invocation='boom_handle_invoke_9_0', array_target=None, array_error=13,
                     member=dict(g['contract']['implementation_member'], uid=9, interface=False))
        dispatch = dict(receivers=[5], interface=7, tables=[dict(id=1, method=7, appended=[dict(target=32)])])
        site = dict(label='s', table=1, opcode=185, resolved_method=7, descriptor='()Ljava/lang/Object;',
                    dispatch=dict(interface=True, resolved_owner=2, symbolic_owner=2, receiver_constraint=2),
                    diagnostic=None)
        selection = dict(selected_dispatch_sites={'s': site})
        plan = L.project([g], dispatch, [table], selection)
        self.assertEqual(plan['sites'], {'s': [2, 2]})
        self.assertIn('boom_m19_body', plan['symbols'])
        self.assertIn('boom_batch_field_record20', plan['symbols'])
        for changes in (dict(opcode=182), dict(diagnostic=17), dict(table=2)):
            with patch.dict(site, changes), self.assertRaises(ValueError):
                L.project([g], dispatch, [table], selection)
        with patch.dict(site['dispatch'], resolved_owner=3), self.assertRaises(ValueError):
            L.project([g], dispatch, [table], selection)


if __name__ == '__main__':
    unittest.main()
