"""Regression cases for original static fields, GC root tails and Field64 pointers."""
import importlib.util
from pathlib import Path
import struct
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / 'scripts' / 'original-static-field-admission.py'
spec = importlib.util.spec_from_file_location('static_field_admission', SCRIPT)
A = importlib.util.module_from_spec(spec)
spec.loader.exec_module(A)


def field(index, name, descriptor, access=10):
    return dict(index=index, name=name, descriptor=descriptor, access=access,
                reference=descriptor.startswith(('L', '[')), declared_storage_bytes=8)


def batch(cid, start, fields):
    state = dict(class_id=cid, name=f'C{cid}', source_sha256=str(cid) * 64, fields=fields)
    roots = [f"boom_s{cid}_{f['index']}" for f in fields if f['reference']]
    roots.append(f'boom_batch_class_failure_root{cid}')
    storage = dict(added_class_ids=[cid], root_symbols=roots, ordinary_roots_before=start,
                   ordinary_roots_after=start + len(roots), complete_source_inverse=True,
                   original_root_prefix_preserved=True)
    return [state], storage


class Image:
    base = 0x140000000

    def __init__(self):
        self.data = bytearray(4096)

    def at(self, address, size):
        return bytes(self.data[address:address + size])

    def initial_zero(self, address, size):
        return self.at(address, size) == bytes(size)


class Admission(unittest.TestCase):
    def setUp(self):
        a, b, c, d = (field(0, 'a', 'J', 2), field(1, 'b', 'Ljava/lang/Object;'),
                      field(0, 'c', '[B'), field(1, 'd', 'J'))
        self.classes = [dict(id=1, name='C1', origin=dict(sha256='1' * 64), fields=[a, b]),
                        dict(id=2, name='C2', origin=dict(sha256='2' * 64), fields=[c, d])]
        self.batches = [batch(1, 5, [dict(b)]), batch(2, 7, [dict(c), dict(d)])]
        previous = dict(field_id=4, holder=3, field_index=0, kind=6, width=8, reference=False, access=10,
                        storage_symbol='boom_s3_0', registered_root_index=None, original_Field64_flags=2,
                        original_Field64_address_function=0)
        self.old = A.STATIC.project([previous], type_capacity=4, field_capacity=5,
                                    root_cells=7, source_sha256='a' * 64)
        self.pages = ('PUBLIC boom_java_unsafe_field_page0\nboom_java_unsafe_field_page0 LABEL BYTE\n'
                      ' DWORD 1,0,2,6\n DWORD 0,1,8,0\n QWORD OFFSET boom_field_map0,0\n DWORD 0,0\n QWORD 0\n'
                      ' DWORD 1,1,10,9\n DWORD 1,1,8,3\n QWORD 0,0\n DWORD 1,0\n QWORD 0\n'
                      ' DWORD 2,0,10,9\n DWORD 2,1,8,3\n QWORD 0,0\n DWORD 2,0\n QWORD 0\n'
                      ' DWORD 2,1,10,6\n DWORD 3,1,8,2\n QWORD 0,0\n DWORD 3,0\n QWORD 0\n')

    def project(self):
        return A.project(self.classes, self.batches, self.old, self.pages, source_sha256='b' * 64)

    def test_backfill_and_new_storage_keep_the_original_field_ids_and_slots(self):
        model, proof = self.project()
        self.assertEqual([(r['field_id'], r['root_index']) for r in model['rows']],
                         [(1, 5), (2, 7), (3, 0xffffffff), (4, 0xffffffff)])
        self.assertEqual(model['rows'][-1], self.old['rows'][0])
        self.assertEqual([r['offset'] for r in proof['records']], [64, 128, 192])
        self.assertEqual(model['root_cells'], 9)
        self.assertEqual(self.old['root_cells'], 7)

    def test_changed_origin(self):
        self.batches[0][0][0]['source_sha256'] = 'f' * 64
        self.assertRaises(ValueError, self.project)

    def test_missing_scalar(self):
        self.batches[1][0][0]['fields'].pop()
        self.assertRaises(ValueError, self.project)

    def test_wrong_descriptor(self):
        self.batches[0][0][0]['fields'][0]['descriptor'] = 'Ljava/lang/String;'
        self.assertRaises(ValueError, self.project)

    def test_changed_field_page_or_instance_map(self):
        for old, new in [('2,1,10,6', '2,1,10,8'), ('QWORD 0,0', 'QWORD OFFSET boom_field_map1,0'),
                         ('DWORD 1,1,8,3', 'DWORD 0,1,8,3'), ('DWORD 1,0\n', 'DWORD 3,0\n')]:
            with self.subTest(new=new):
                original = self.pages
                self.pages = self.pages.replace(old, new, 1)
                self.assertRaises(ValueError, self.project)
                self.pages = original

    def test_swapped_failure_root(self):
        self.batches[1][1]['root_symbols'].reverse()
        self.assertRaises(ValueError, self.project)

    def test_noncontiguous_root_tail(self):
        self.batches[1][1]['ordinary_roots_before'] += 1
        self.assertRaises(ValueError, self.project)

    def test_no_partial_backfill_of_an_existing_batch(self):
        self.old['root_cells'] = 6
        self.assertRaises(ValueError, self.project)

    def test_duplicate_batch(self):
        self.batches.append(batch(1, 9, self.batches[0][0][0]['fields']))
        self.assertRaises(ValueError, self.project)

    def linked(self):
        model, proof = self.project()
        image = Image()
        symbols = dict(boom_unsafe_static_pool=128, boom_unsafe_static_rows=256,
                       boom_probe_static_roots=512, boom_probe_static_root_count=640,
                       boom_java_unsafe_field_page0=1024, boom_s1_1=552, boom_s2_0=568,
                       boom_s2_1=768, boom_s3_0=776)
        def put(at, fmt, *args):
            struct.pack_into('<' + fmt, image.data, at, *args)
        put(128 + 24, '3Q', image.base + 256, image.base + 512, image.base + 640)
        put(128 + 72, '4I', 4, 48, 4, 9)
        put(640, 'Q', 9)
        for item in proof['records']:
            put(1024 + item['offset'], '8I2Q2IQ', *item['values'])
        for index, row in enumerate(model['rows']):
            put(256 + index * 48, '6IQ2IQ', row['field_id'], row['holder'], row['field_index'],
                row['kind'], row['width'], int(row['reference']), image.base + symbols[row['storage_symbol']],
                row['root_index'], row['access'], image.base + 1024 + row['field_id'] * 64)
        return image, symbols, proof

    def test_linked_uses_binary_search_in_complete_directory(self):
        result = A.verify_linked(*self.linked())
        self.assertEqual(result, dict(verified=True, bindings=3, root_cells=9, total_bindings=4))

    def test_corrupt_field_pointer_cell_header_or_initial_contents(self):
        for address in (128 + 24, 128 + 84, 256 + 24, 256 + 40, 256 + 48, 552, 640, 768, 1024 + 64 + 32):
            with self.subTest(address=address):
                image, symbols, proof = self.linked()
                image.data[address] ^= 1
                self.assertRaises(ValueError, A.verify_linked, image, symbols, proof)

    def test_wrong_root_address(self):
        image, symbols, proof = self.linked()
        symbols['boom_s2_0'] += 8
        self.assertRaises(ValueError, A.verify_linked, image, symbols, proof)
