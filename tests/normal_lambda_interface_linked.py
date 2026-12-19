import importlib.util
from pathlib import Path
import struct
import unittest


path = Path(__file__).resolve().parents[1] / 'scripts' / 'normal-lambda-interface-linked.py'
spec = importlib.util.spec_from_file_location('interface_links', path)
M = importlib.util.module_from_spec(spec)
spec.loader.exec_module(M)


class Image:
    base = 0x140000000

    def __init__(self):
        self.data = bytearray(1024)
        self.executable = {600, 640, 680}

    def at(self, addr, size):
        return self.data[addr:addr + size]

    def virtual_section(self, addr, size):
        return dict(flags=0x20000000 if addr in self.executable else 0)

    def table(self, addr, rows, start):
        struct.pack_into('<4IQ', self.data, addr, 0x56445350, 1, rows, 0, self.base + start)

    def row(self, addr, cid, entry, error=0):
        struct.pack_into('<IIQ', self.data, addr, cid, error, self.base + entry)


def record(cid, target, owner):
    return dict(type_id=cid, class_id=cid, type=dict(id=cid, ancestors=[1, owner, owner+1]),
                contract=dict(interface=dict(class_id=owner+1), sam_name='run', sam_descriptor='()V'),
                methods=[dict(id=target, class_id=cid, name='run', descriptor='()V', access=0x1011)])


def edit(tid, uid, old, *ids):
    return dict(id=tid, resolved_method=uid, old_rows=old, new_rows=old+len(ids),
                appended_receiver_types=list(ids))


class LinkedInterfaces(unittest.TestCase):
    def setUp(self):
        self.image = im = Image()
        self.symbols = dict(boom_batch_vtable2=32, boom_batch_vtable3=64,
                            boom_m101=600, boom_m102=640, boom_m103=680)
        self.baseline = dict(boom_batch_vtable2=dict(rows=1, rva=6000),
                             boom_batch_vtable3=dict(rows=2, rva=8000))
        self.directory = [dict(table_id=2, method_uid=8, holder=4, declared_slot=0, access=1025),
                          dict(table_id=3, method_uid=9, holder=6, declared_slot=0, access=1025)]
        self.declarations = {i: dict(owner=h, slot=0, access=1025, name='run', descriptor='()V')
                             for i, h in [(8, 4), (9, 6)]}
        self.batches = [([record(20, 101, 4)], [edit(2, 8, 1, 20)]),
                        ([record(21, 102, 6)], [edit(3, 9, 2, 21)]),
                        ([record(22, 103, 4)], [edit(2, 8, 2, 22)])]
        im.table(32, 3, 128)
        im.table(64, 3, 256)
        im.row(144, 20, 600)
        im.row(160, 22, 680)
        im.row(288, 21, 640)

    def verify(self):
        return M.verify(self.image, self.symbols, self.baseline, self.directory,
                        self.batches, self.declarations)

    def test_inherited_and_repeated_table_in_relocated_image(self):
        result = self.verify()
        self.assertEqual(result['boom_batch_vtable2']['receivers'],
                         [dict(receiver=20, method=101), dict(receiver=22, method=103)])
        self.assertEqual(result['boom_batch_vtable3']['table'], 64)
        self.assertEqual(self.baseline['boom_batch_vtable2']['rows'], 1)

    def test_removed_previous_batch(self):
        self.batches.pop(0)
        self.assertRaises(ValueError, self.verify)

    def test_no_reusing_an_old_count(self):
        self.batches[-1][1][0].update(old_rows=1, new_rows=2)
        self.assertRaises(ValueError, self.verify)

    def test_stale_linked_count(self):
        self.image.table(32, 2, 128)
        self.assertRaises(ValueError, self.verify)

    def test_retained_receiver_target_or_error_changed(self):
        for cid, target, error in [(19, 600, 0), (20, 640, 0), (20, 600, 1)]:
            with self.subTest(cid=cid, target=target, error=error):
                self.image.row(144, cid, target, error)
                self.assertRaises(ValueError, self.verify)

    def test_noncode_target(self):
        self.image.executable.remove(680)
        self.assertRaises(ValueError, self.verify)

    def test_interface_owner_must_be_ancestor(self):
        self.batches[0][0][0]['type']['ancestors'].remove(4)
        self.assertRaises(ValueError, self.verify)

    def test_original_declaration_changed(self):
        self.declarations[8]['descriptor'] = '(I)V'
        self.assertRaises(ValueError, self.verify)

    def test_missing_generated_class(self):
        self.batches[1][0].append(record(22, 104, 6))
        self.assertRaises(ValueError, self.verify)

    def test_duplicate_table_edit(self):
        self.batches[0][1].append(edit(2, 8, 2, 20))
        self.assertRaises(ValueError, self.verify)

    def test_static_implementation(self):
        self.batches[0][0][0]['methods'][0]['access'] |= 8
        self.assertRaises(ValueError, self.verify)

    def test_order_within_a_batch(self):
        self.batches = [([record(20, 101, 4), record(21, 102, 6), record(22, 103, 4)],
                         [edit(2, 8, 1, 22, 20), edit(3, 9, 2, 21)])]
        self.assertRaises(ValueError, self.verify)
