"""Exercise the retained Object and Supplier rows before and after PE relocation."""
import importlib.util
from pathlib import Path
import struct
import unittest
from unittest.mock import patch

from normal_lambda_supplier_consumers import supplier


spec = importlib.util.spec_from_file_location(
    'supplier_linked', Path(__file__).resolve().parents[1] / 'scripts/normal-lambda-supplier-linked-source.py')
L = importlib.util.module_from_spec(spec)
spec.loader.exec_module(L)


def table(tid, target=None):
    n = 1 if target is None else 2
    text = (f'\nboom_batch_vtable{tid} DWORD 056445350h,1,{n},0\n'
            f' QWORD OFFSET boom_batch_vrows{tid},0\n DWORD 13,0\n'
            f'boom_batch_vrows{tid} LABEL BYTE\n DWORD 4,0\n QWORD OFFSET boom_m13\n')
    if target is not None:
        text += f' DWORD 5,0\n QWORD OFFSET boom_m{target}\n'
    return text


class Image:
    base = 0x140000000

    def __init__(self, plan):
        self.symbols = {name: 0x100 + index * 0x10 for index, name in enumerate(plan['symbols'])}
        self.data = bytearray(0x2000)
        for row in plan['tables']:
            addr = 0x1000 + row['id'] * 0x100
            self.symbols['boom_batch_vtable' + str(row['id'])] = addr
            struct.pack_into('<4IQ', self.data, addr, 0x56445350, 1, 2, 0, self.base + addr + 40)
            target = self.symbols['boom_m' + str(row['target'])]
            struct.pack_into('<2IQ', self.data, addr + 56, 5, 0, self.base + target)
        self.symbols['boom_batch_vconstraints_site'] = 0x1700
        struct.pack_into('<2Q', self.data, 0x1700, self.base + self.symbols['boom_t7'],
                         self.base + self.symbols['boom_t2'])

    def at(self, rva, count):
        return self.data[rva:rva+count]

    def virtual_section(self, rva, count):
        if not 0 < rva < rva + count <= len(self.data):
            raise ValueError('Bounds')
        return dict(flags=0x60000000 if rva < 0x1000 else 0x40000000)


class LinkedSupplierTests(unittest.TestCase):
    def setUp(self):
        _, _, _, self.g, self.normal = supplier()
        self.changes, self.inherited, tables = [], [], {}
        self.before, self.after = '', ''
        for tid, method, interface in ((1, 6, True), (2, 7, False), (3, 7, True)):
            tables[str(tid)] = dict(id=tid, resolved_method=method, interface=interface)
            self.changes.append(dict(id=tid, resolved_method=method, old_rows=1, new_rows=2,
                                     appended_receiver_types=[5]))
            self.before += table(tid)
            self.after += table(tid, 16 if method == 6 else method)
            if method == 7:
                self.inherited.append(dict(type_id=5, host=3, CP=7, normal_entry_not_body=True,
                                           selection=dict(kind='original-Object-superclass'),
                                           selected_target=dict(holder=1, UID=7), resolved_UID=7, entry='boom_m7'))
        self.site = dict(label='site', table=1, opcode=185, resolved_method=6, descriptor='()Ljava/lang/Object;',
                         dispatch=dict(interface=True, resolved_owner=2, symbolic_owner=7, receiver_constraint=2),
                         diagnostic=None)
        self.selection = dict(selected_dispatch_sites={'site': self.site}, selected_dispatch_tables=tables)

    def project(self):
        return L.project(self.g, self.normal, self.changes, self.inherited, self.selection, self.before, self.after)

    def static_plan(self, result='Ljava/lang/Long;'):
        plan = self.g['contract']
        del plan['boxing_member']
        plan.update(rule='normal-lambda-static-reference-v1', implementation_result=result,
                    instantiated_result=result, instantiated_descriptor='()' + result)
        target = plan['implementation_member']
        target['descriptor'] = plan['implementation']['descriptor'] = '()' + result
        self.selection.update(selected_methods={'8': dict(class_id=3, name=target['name'],
                              descriptor=target['descriptor'], code_sha256=target['code_sha256'],
                              source_sha256=target['class_sha256'])},
                              selected_function_sha256={'boom_m8': 'a' * 64, 'boom_m8_body': 'b' * 64})
        return plan

    def static_dispatch(self):
        return L.project_static_reference(self.g, self.normal, self.changes, self.inherited,
                                          self.selection, self.before, self.after)

    def test_static_reference_links_without_boxing(self):
        self.static_plan()
        plan = self.static_dispatch()
        self.assertEqual(set(plan['entries']), {'boom_batch_call_3_7_186', 'boom_m15', 'boom_m16',
                                                'boom_m8', 'boom_m8_body'})
        image = Image(plan)
        L.verify(image, image.symbols, plan)
        image.symbols['boom_m8_body'] = 0
        self.assertRaises(ValueError, L.verify, image, image.symbols, plan)

    def test_static_array_result_and_rejected_primitive(self):
        self.static_plan('[[I')
        self.assertEqual(self.static_dispatch()['method'], 16)
        self.g['contract']['implementation_result'] = 'I'
        self.assertRaises(ValueError, self.static_dispatch)

    def test_static_source_and_member_cannot_drift(self):
        p = self.static_plan()
        for obj, change in [(p, dict(captures=['Ljava/lang/Object;'])), (p, dict(boxing_member={})),
                            (p, dict(binding_label='boom_batch_call_3_6_186')),
                            (p['implementation'], dict(reference_kind=7)),
                            (p['implementation_member'], dict(access=2)),
                            (p['implementation_member'], dict(class_id=4)),
                            (p['implementation_member'], dict(descriptor='()J')),
                            (self.selection['selected_methods']['8'], dict(code_sha256='f' * 64)),
                            (self.selection, dict(selected_function_sha256={'boom_m8': 'a' * 64})),
                            (self.g['layout'], dict(fields=[{}])),
                            (self.g['methods'][1], dict(name='other'))]:
            with self.subTest(change=change), patch.dict(obj, change):
                self.assertRaises(ValueError, self.static_dispatch)

    def test_both_object_call_modes_and_original_targets(self):
        plan = self.project()
        self.assertEqual([r['target'] for r in plan['tables']], [16, 7, 7])
        self.assertEqual(plan['sites']['site'], dict(symbolic_owner=7, receiver_constraint=2))
        self.assertTrue({'boom_m8_body', 'boom_m9', 'boom_m15', 'boom_m16'} <= set(plan['entries']))
        image = Image(plan)
        rows = L.verify(image, image.symbols, plan)
        self.assertEqual([r['row_RVA'] for r in rows], [0x1138, 0x1238, 0x1338])

    def test_wrong_inherited_identity_or_missing_occurrence(self):
        row = self.inherited[0]
        for obj, key, bad in ((row, 'CP', 4), (row, 'entry', 'boom_m7_body'), (row, 'normal_entry_not_body', False),
                              (row['selected_target'], 'holder', 3), (row['selected_target'], 'UID', 8),
                              (row['selection'], 'kind', 'unresolved')):
            with patch.dict(obj, {key: bad}), self.assertRaises(ValueError):
                self.project()
        self.inherited.pop()
        with self.assertRaises(ValueError):
            self.project()

    def test_changed_old_row_or_bad_append(self):
        original = self.after
        for pattern, bad in (('2,0\n QWORD', '3,0\n QWORD'), ('4,0\n', '8,0\n'),
                             ('boom_m13', 'boom_m12'), ('5,0\n', '5,1\n'),
                             ('boom_m16', 'boom_m8_body'), ('boom_m7', 'boom_m7_body')):
            self.after = original.replace(pattern, bad, 1)
            self.assertNotEqual(original, self.after)
            with self.assertRaises(ValueError):
                self.project()

    def test_ambiguous_or_missing_table(self):
        self.changes.append(self.changes[0])
        with self.assertRaises(ValueError):
            self.project()
        self.changes.pop()
        self.changes.pop(0)
        with self.assertRaises(ValueError):
            self.project()

    def test_interface_and_inherited_symbolic_owner_are_distinct(self):
        for key, bad in (('label', 'unexpected'), ('opcode', 182), ('resolved_method', 7),
                         ('descriptor', '()J'), ('diagnostic', 18), ('table', 999)):
            with patch.dict(self.site, {key: bad}), self.assertRaises(ValueError):
                self.project()
        with patch.dict(self.site['dispatch'], resolved_owner=7), self.assertRaises(ValueError):
            self.project()

    def test_relocated_header_row_and_receiver_constraints(self):
        plan = self.project()
        image = Image(plan)
        for start, size in ((0x1100, 24), (0x1138, 16), (0x1238, 16), (0x1338, 16), (0x1700, 16)):
            for pos in range(start, start + size):
                image.data[pos] ^= 1
                with self.subTest(pos=pos), self.assertRaises(ValueError):
                    L.verify(image, image.symbols, plan)
                image.data[pos] ^= 1

    def test_sections_and_aliases(self):
        plan = self.project()
        image = Image(plan)
        for name, bad in (('boom_m16', 0x1800), ('boom_batch_vtable1', 0x1101),
                          ('boom_batch_vtable3', 0x1200), ('boom_batch_vconstraints_site', 0x100)):
            with patch.dict(image.symbols, {name: bad}), self.assertRaises(ValueError):
                L.verify(image, image.symbols, plan)


if __name__ == '__main__':
    unittest.main()
