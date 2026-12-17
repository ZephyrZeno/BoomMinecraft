"""Check class-file provenance and PC-scoped Win64 static int references."""
from hashlib import sha256
import importlib.util
from pathlib import Path
import struct
import unittest


spec = importlib.util.spec_from_file_location(
    'static_int', Path(__file__).resolve().parents[1] / 'scripts/original-static-int-linked.py')
S = importlib.util.module_from_spec(spec)
spec.loader.exec_module(S)


def sample(access=24, tag=9, opcode=179, name='<clinit>', descriptor='I', *,
           owner='A', parent='java/lang/Object', declares=True, interfaces=False):
    """Class A has one static field and one method. #6 names the field."""
    def text(value):
        return struct.pack('>BH', 1, len(value)) + value.encode('ascii')

    pack = struct.pack
    pool = (text(owner) + pack('>BH', 7, 1) + text('x') + text(descriptor)
            + pack('>BHH', 12, 3, 4) + pack('>BHH', tag, 2, 5) + text(name)
            + text('()V') + text('Code') + text(parent) + pack('>BH', 7, 10))
    if interfaces:
        pool += text('LookupInterface') + pack('>BH', 7, 12)
    code = bytes((3, opcode, 0, 6, 177)) if opcode == 179 else bytes((opcode, 0, 6, 87, 177))
    body = pack('>HHI', 1, 0, len(code)) + code + bytes(4)
    blob = (pack('>IHHH', 0xcafebabe, 0, 52, 14 if interfaces else 12) + pool + pack('>3H', 33, 2, 11)
            + (pack('>HH', 1, 13) if interfaces else bytes(2))
            + (pack('>5H', 1, access, 3, 4, 0) if declares else bytes(2))
            + pack('>6HI', 1, 8, 7, 8, 1, 9, len(body)) + body + bytes(2))
    digest = sha256(blob).hexdigest()
    cls = dict(id=7, name=owner, access=33, method_ids=[71], origin=dict(loader='example', sha256=digest))
    method = dict(Class=7, UID=71, declared_slot=0, name=name, descriptor='()V',
                  Class_SHA256=digest, Code_SHA256=sha256(code).hexdigest(), Code_hex=code.hex(),
                  emitted_PCs=[0, 1, 4] if opcode == 179 else [0, 3, 4])
    kind, width = (1, 1) if descriptor == 'Z' else (5, 4)
    row = dict(holder=7, field_index=0, field_id=42, storage_symbol='boom_s7_0',
               access=access, kind=kind, width=width, reference=False, root_index=0xffffffff)
    return [method], {7: cls}, {7: blob}, dict(rows=[row])


def reference_sample(descriptor='Lpkg/Handle;', **kwargs):
    args = sample(descriptor=descriptor, **dict({'opcode': 178}, **kwargs))
    directory = args[-1]
    directory['root_cells'] = 4
    directory['rows'][0].update(kind=9, width=8, reference=True, root_index=2)
    return args


class SourceTest(unittest.TestCase):
    def test_read_registered_object(self):
        args = reference_sample()
        op, = S.plan(*args, reference_reads=True)
        self.assertEqual((op['symbol'], op['root_index'], op['root_count']), ('boom_s7_0', 2, 4))
        self.assertRaises(ValueError, S.plan, *args)

    def test_object_reads_require_field_descriptor(self):
        for desc in ('I', 'L;', 'La/b', 'La//b;', 'Lfoo;Lbar;', 'L/x;', '[Ljava/lang/String;'):
            with self.subTest(desc=desc), self.assertRaises(ValueError):
                S.plan(*reference_sample(desc), reference_reads=True)

    def test_reject_object_store_and_volatile(self):
        for args in (reference_sample(opcode=179), reference_sample(access=72), reference_sample(tag=10)):
            with self.assertRaises(ValueError):
                S.plan(*args, reference_reads=True)

    def test_reject_invalid_reference_root(self):
        for index in (-1, 4, 0xffffffff, True, None):
            args = reference_sample()
            args[-1]['rows'][0]['root_index'] = index
            with self.subTest(index=index), self.assertRaises(ValueError):
                S.plan(*args, reference_reads=True)

    def test_require_reference_storage(self):
        for key, value in [('kind', 8), ('width', 4), ('reference', 1), ('reference', False)]:
            args = reference_sample()
            args[-1]['rows'][0][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                S.plan(*args, reference_reads=True)


    def inherited(self, *, interfaces=False, shadow=False, parent='C', loader='example', access=25):
        methods, classes, blobs, _ = sample(opcode=178, parent='B', declares=False, interfaces=interfaces)
        for cid, name, base, declares in [(8, 'B', parent, shadow), (9, 'C', 'java/lang/Object', True)]:
            _, host, data, directory = sample(access, opcode=178, owner=name, parent=base, declares=declares)
            classes[cid] = dict(host[7], id=cid, method_ids=[cid * 10])
            blobs[cid] = data[7]
        classes[9]['origin']['loader'] = loader
        directory['rows'][0].update(holder=9, storage_symbol='boom_s9_0')
        return S.plan(methods, classes, blobs, directory)

    def test_inherited_storage_uses_declaring_class(self):
        op, = self.inherited()
        self.assertEqual((op['symbolic_owner'], op['owner'], op['symbol'], op['foreign']),
                         (7, 9, 'boom_s9_0', True))

    def test_reject_ambiguous_or_inaccessible_inheritance(self):
        for args in (dict(interfaces=True), dict(shadow=True), dict(parent='A'),
                     dict(parent='Other'), dict(loader='other'), dict(access=26)):
            with self.subTest(args=args), self.assertRaises(ValueError):
                self.inherited(**args)

    def test_boolean_descriptor_survives_integer_stack_representation(self):
        for opcode in (178, 179):
            op, = S.plan(*sample(descriptor='Z', opcode=opcode))
            self.assertEqual(op['descriptor'], 'Z')

    def test_reject_mismatched_boolean_layout(self):
        for kind, width in [(5, 4), (1, 4), (5, 1)]:
            args = sample(descriptor='Z')
            args[-1]['rows'][0].update(kind=kind, width=width)
            with self.subTest(kind=kind, width=width), self.assertRaises(ValueError):
                S.plan(*args)

    def test_byte_descriptor_is_not_boolean(self):
        args = sample(descriptor='B')
        args[-1]['rows'][0].update(kind=1, width=1)
        with self.assertRaises(ValueError):
            S.plan(*args)

    def test_read_and_final_write(self):
        for opcode in (178, 179):
            op, = S.plan(*sample(opcode=opcode))
            self.assertEqual((op['caller'], op['PC'], op['opcode'], op['field'], op['foreign']),
                             (71, int(opcode == 179), opcode, 'x', False))

    def test_reject_method_reference_and_invalid_access(self):
        for args in [dict(tag=10), dict(access=0), dict(access=72), dict(name='write')]:
            with self.subTest(args=args), self.assertRaises(ValueError):
                S.plan(*sample(**args))

    def test_reject_swapped_code_and_storage(self):
        for part in ['code', 'blob', 'width', 'root', 'duplicate']:
            methods, classes, blobs, table = sample()
            row = table['rows'][0]
            if part == 'code':
                methods[0]['Code_hex'] = 'b1'
            elif part == 'blob':
                blobs[7] += b'\0'
            elif part == 'width':
                row['width'] = 8
            elif part == 'root':
                row['root_index'] = 0
            else:
                table['rows'].append(row)
            with self.subTest(part=part), self.assertRaises(ValueError):
                S.plan(methods, classes, blobs, table)


class LinkedTest(unittest.TestCase):
    base = 0x140000000

    def at(self, start, length):
        return self.data[start:start + length]

    def virtual_section(self, start, length):
        return dict(flags={1: 0x20000000, 2: 0x80000000, 3: 0}[start >> 12])

    def check(self, opcode=178, sequence='lca', cell=0x2000, field=42, slot=48, foreign=True,
              descriptor='I', mask=b'', layout=None, prologue=b'', assembly=None):
        op, = S.plan(*sample(opcode=opcode, descriptor=descriptor))
        op['foreign'] = foreign
        symbols = dict(boom_m71_body=0x1000, boom_s7_0=0x2000, boom_unsafe_static_rows=0x3000,
                       boom_class7=0x3800, boom_class_ensure32=0x1200)
        self.data = bytearray(0x4000)
        kind, width = layout or ((1, 1) if descriptor == 'Z' else (5, 4))
        struct.pack_into('<6IQ2I', self.data, 0x3000, field, 7, 0, kind, width, 0, self.base + 0x2000,
                         0xffffffff, 24)
        code = bytearray(prologue)
        ops = {'l': (b'\x48\x8d\x0d', 0x3800), 'c': (b'\xe8', 0x1200),
               'a': (b'\x8b\x05' if opcode == 178 else b'\x48\x89\x05', cell)}
        code.extend(b'\xc7\x44\x24\x30' + struct.pack('<I', op['PC']))
        for key in sequence:
            if key == 'a':
                code.extend(mask)
            prefix, target = ops[key]
            code.extend(prefix)
            code.extend(struct.pack('<i', target - (0x1000 + len(code) + 4)))
        code.extend(b'\xc7\x44\x24' + struct.pack('<BI', slot, op['PC'] + 3))
        if opcode == 178:
            code.extend(b'\xc7\x44\x24' + struct.pack('<BI', slot, 4))
        self.data[0x1000:0x1000 + len(code)] = code
        frames = dict(runtime_functions=[(0x1000, 0x1000 + len(code), 0)])
        return S.verify(self, symbols, frames, [op], assembly=assembly)

    def object_read(self, *, index=2, registered=2, count=4, load=b'\x48\x8b\x05', ref=1,
                    width=8, cell=0x2020):
        op, = S.plan(*reference_sample(), reference_reads=True)
        self.data = bytearray(0x4000)
        symbols = dict(boom_m71_body=0x1000, boom_s7_0=0x2020, boom_unsafe_static_rows=0x3000,
                       boom_probe_static_roots=0x2020 - 8 * registered, boom_probe_static_root_count=0x3100)
        struct.pack_into('<6IQ2I', self.data, 0x3000, 42, 7, 0, 9, width, ref, self.base + 0x2020, index, 24)
        struct.pack_into('<Q', self.data, 0x3100, count)
        before = bytes.fromhex('c744243000000000')
        after = bytes.fromhex('c744243003000000')
        offset = 0x1000 + len(before) + len(load) + 4
        body = before + load + struct.pack('<i', cell - offset) + after
        self.data[0x1000:0x1000+len(body)] = body
        frames = dict(runtime_functions=[(0x1000, 0x1000 + len(body), 0)])
        return S.verify(self, symbols, frames, [op])

    def test_read_reference_full_width(self):
        row, = self.object_read()
        self.assertEqual((row['cell_RVA'], row['access_RVA']), (0x2020, 0x1008))

    def test_reject_misdirected_or_short_object_load(self):
        for change in (dict(cell=0x2028), dict(load=b'\x8b\x05'), dict(load=b'\x48\x89\x05')):
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.object_read(**change)

    def test_reject_root_block_mismatch(self):
        for change in (dict(index=1), dict(registered=1), dict(count=3), dict(count=5)):
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.object_read(**change)

    def test_reject_scalar_binding_in_image(self):
        for change in (dict(ref=0), dict(width=4)):
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.object_read(**change)

    def trace(self, pcs=(0, 3, 4), slot=48):
        return ''.join(f'boom_m71_body_L{pc}:\n    mov DWORD PTR [rsp+{slot}], {pc}\n' for pc in pcs)

    def test_initial_read_after_qword_frame_clear(self):
        clear = b'\x48\xc7\x44\x24\x18' + bytes(4)
        with self.assertRaises(ValueError):
            self.check(prologue=clear)
        result = self.check(prologue=clear, assembly=self.trace())
        self.assertEqual(result[0]['access_RVA'], 0x1014 + len(clear))

    def test_reject_duplicate_or_mismatched_full_trace(self):
        duplicate = b'\xc7\x44\x24\x30' + bytes(4)
        for args in (dict(prologue=duplicate), dict(slot=56), dict(assembly=self.trace((0, 3))),
                     dict(assembly=self.trace(slot=56)), dict(assembly=self.trace((0, 4, 3)))):
            with self.subTest(args=args), self.assertRaises(ValueError):
                self.check(**dict({'assembly': self.trace()}, **args))

    def test_relative_read_and_full_slot_write(self):
        self.assertEqual(self.check()[0]['access_RVA'], 0x1014)
        self.assertEqual(self.check(179, 'a', foreign=False)[0]['access_RVA'], 0x1008)

    def test_boolean_load_and_narrow_store(self):
        self.assertEqual(self.check(descriptor='Z')[0]['access_RVA'], 0x1014)
        result = self.check(179, 'a', foreign=False, descriptor='Z', mask=b'\x83\xe0\x01')
        self.assertEqual(result[0]['access_RVA'], 0x100b)

    def test_reject_unmasked_or_wrong_boolean_store(self):
        for mask in (b'', b'\x83\xe0\x03', b'\x83\xe0\x01\x90'):
            with self.subTest(mask=mask), self.assertRaises(ValueError):
                self.check(179, 'a', foreign=False, descriptor='Z', mask=mask)

    def test_reject_wrong_linked_directory_width(self):
        with self.assertRaises(ValueError):
            self.check(descriptor='Z', layout=(1, 4))

    def test_class_initialization_is_required_before_access(self):
        for seq in ('a', 'la', 'ca', 'cla', 'alc', 'lcaac'):
            with self.subTest(seq=seq), self.assertRaises(ValueError):
                self.check(sequence=seq)

    def test_wrong_storage_duplicate_load_or_trace_slot(self):
        for args in [dict(cell=0x2008), dict(field=43), dict(sequence='lcaa'), dict(slot=56)]:
            with self.subTest(args=args), self.assertRaises(ValueError):
                self.check(**args)


if __name__ == '__main__':
    unittest.main()
