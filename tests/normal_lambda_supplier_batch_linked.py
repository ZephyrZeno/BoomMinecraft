"""Check every appended Supplier receiver, including non-final rows."""
from copy import deepcopy
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import struct
import unittest

import normal_lambda_supplier_linked_source as single


spec = spec_from_file_location('supplier_batch', Path(__file__).resolve().parents[1]
                               / 'scripts' / 'normal-lambda-supplier-batch-linked.py')
B = module_from_spec(spec)
spec.loader.exec_module(B)


class Image(single.Image):
    def __init__(self, plan):
        self.symbols = {name: 0x100 + i * 0x10 for i, name in enumerate(plan['symbols'])}
        self.data = bytearray(0x2000)
        for row in plan['tables']:
            addr = 0x1000 + row['id'] * 0x100
            self.symbols['boom_batch_vtable' + str(row['id'])] = addr
            struct.pack_into('<4IQ', self.data, addr, 0x56445350, 1, 4, 0, self.base + addr + 40)
            for i, uid in enumerate(row['targets']):
                struct.pack_into('<2IQ', self.data, addr + 56 + 16 * i, 5 + i, 0,
                                 self.base + self.symbols[f'boom_m{uid}'])
        self.symbols['boom_batch_vconstraints_site'] = 0x1700
        struct.pack_into('<2Q', self.data, 0x1700, self.base + self.symbols['boom_t7'],
                         self.base + self.symbols['boom_t2'])


class Batch(unittest.TestCase):
    def setUp(self):
        fixture = single.LinkedSupplierTests()
        fixture.setUp()
        fixture.static_plan()
        self.selection = fixture.selection
        self.records, self.inherited, self.normal = [], [], dict(per_record={})
        for i in range(3):
            cid = 5 + i
            g = deepcopy(fixture.g)
            g['type_id'] = cid
            g['contract'].update(constant=7 + i, binding_label=f'boom_batch_call_3_{7 + i}_186')
            for j, method in enumerate(g['methods']):
                method.update(id=14 + 3 * i + j, class_id=cid)
            self.records.append(g)
            self.normal['per_record'][str(cid)] = deepcopy(fixture.normal['per_record']['5'])
            self.inherited.extend(dict(r, type_id=cid, CP=7 + i) for r in fixture.inherited)
        self.before, self.after = fixture.before, ''
        self.changes = fixture.changes
        for row in self.changes:
            tid = row['id']
            row.update(appended_receiver_types=[5, 6, 7], new_rows=4)
            self.after += single.table(tid).replace('056445350h,1,1,0', '056445350h,1,4,0')
            for i in range(3):
                uid = 16 + 3 * i if tid == 1 else 7
                self.after += f' DWORD {5 + i},0\n QWORD OFFSET boom_m{uid}\n'

    def project(self):
        return B.project(self.records, self.normal, self.changes, self.inherited,
                         self.selection, self.before, self.after)

    def test_all_rows_and_constraints(self):
        plan = self.project()
        image = Image(plan)
        rows = B.verify(image, image.symbols, plan)
        self.assertEqual([r['receiver'] for r in rows], [5, 6, 7] * 3)
        self.assertEqual([r['target_RVA'] for r in rows[:3]],
                         [image.symbols[f'boom_m{uid}'] for uid in (16, 19, 22)])

    def test_middle_receiver_and_inherited_pointer(self):
        plan = self.project()
        for addr in (0x1100 + 72, 0x1200 + 56, 0x1300 + 88):
            for offset in (0, 4, 8):
                with self.subTest(row=addr, offset=offset):
                    image = Image(plan)
                    image.data[addr + offset] ^= 1
                    self.assertRaises(ValueError, B.verify, image, image.symbols, plan)

    def test_changed_constraints_or_body(self):
        plan = self.project()
        image = Image(plan)
        image.data[0x1700] ^= 1
        self.assertRaises(ValueError, B.verify, image, image.symbols, plan)
        image = Image(plan)
        image.symbols['boom_m19_body'] = 0
        self.assertRaises(ValueError, B.verify, image, image.symbols, plan)

    def test_reject_reordered_rows(self):
        self.changes[1]['appended_receiver_types'].reverse()
        self.assertRaises(ValueError, self.project)

    def test_reject_middle_target_change(self):
        self.after = self.after.replace('OFFSET boom_m19', 'OFFSET boom_m16')
        self.assertRaises(ValueError, self.project)

    def test_reject_changed_old_rows(self):
        self.after = self.after.replace('OFFSET boom_m13', 'OFFSET boom_m16', 1)
        self.assertRaises(ValueError, self.project)

    def test_reject_aliases_and_missing_targets(self):
        self.records[1]['methods'][0]['id'] = 14
        self.assertRaises(ValueError, self.project)
        self.records[1]['methods'][0]['id'] = 17
        del self.selection['selected_function_sha256']['boom_m8_body']
        self.assertRaises(ValueError, self.project)

    def test_reject_missing_inherited_proof_for_one_class(self):
        self.inherited[2] = self.inherited[0]
        self.assertRaises(ValueError, self.project)

    def test_reject_missing_interface_table(self):
        self.changes.pop(0)
        self.assertRaises(ValueError, self.project)

    def test_reject_changed_class_identity(self):
        self.records[1]['methods'][1]['class_id'] = 7
        self.assertRaises(ValueError, self.project)


if __name__ == '__main__':
    unittest.main()
