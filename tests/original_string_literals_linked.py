"""Check real classfile constants and a small in-memory image without a game installation."""
from copy import deepcopy
from hashlib import sha256
import importlib.util
from io import BytesIO
import json
from pathlib import Path
import struct
import unittest
import zipfile


spec = importlib.util.spec_from_file_location(
    'linked_strings', Path(__file__).resolve().parents[1] / 'scripts/original-string-literals-linked.py')
L = importlib.util.module_from_spec(spec)
spec.loader.exec_module(L)


def class_file(code, value):
    def utf(data):
        return struct.pack('>BH', 1, len(data)) + data

    cp = [utf(b'Example'), b'\x07\x00\x01', utf(b'java/lang/Object'), b'\x07\x00\x03',
          utf(b'run'), utf(b'()V'), utf(b'Code'), utf(value), b'\x08\x00\x08']
    head = struct.pack('>IHHH', 0xcafebabe, 0, 52, len(cp) + 1) + b''.join(cp)
    body = struct.pack('>HHI', 1, 0, len(code)) + code + bytes(4)
    return (head + struct.pack('>11HI', 0x21, 2, 4, 0, 0, 1, 9, 5, 6, 1, 7, len(body))
            + body + bytes(2))


class LiteralCalls(unittest.TestCase):
    base = 0x140000000

    def setUp(self):
        # ldc String, ldc Class and ldc_w of the original String.
        self.prepare(b'\xc0\x80\xe4\xb8\xad', [0, 0x4e2d])

    def prepare(self, encoded, units):
        code = bytes.fromhex('12 09 57 12 02 57 13 0009 57 b1')
        blob = class_file(code, encoded)
        digest = sha256(blob).hexdigest()
        self.originals = {3: (dict(name='Example', id=3, origin=dict(sha256=digest), method_ids=[41]), blob)}
        self.label = 'boom_batch_literal_load_3_9'
        binding = dict(kind='string_literal_resolution', caller_class=3, caller_method=41, constant=9,
                       resolved_method=None, descriptor='Ljava/lang/String;', label=self.label,
                       protocol='java/lang/String')
        self.method = dict(UID=41, Class=3, Class_SHA256=digest, declared_slot=0, name='run', access=9,
                           descriptor='()V', Code_SHA256=sha256(code).hexdigest(), Code_hex=code.hex(),
                           emitted_PCs=[0, 2, 3, 5, 6, 9, 10], bindings=[dict(binding, opcode=op) for op in (18, 19)])
        self.meta = dict(abi=1, compact_strings=True, canonical_strings=258, root_cells=516, entry_page_size=256)
        self.aliases = [dict(class_id=3, constant=9, symbol=self.label, canonical=257)]
        self.entries = [dict(id=257, utf16=units, java_hash=L.LITERALS.java_hash(units))]
        self.symbols = {L.POOL: 1024, L.COUNT: 1104, L.RESOLVE: 768, self.label: 512, 'boom_m41_body': 256}
        self.memory = bytearray(4096)
        self.flags = 0x40000040
        at = 256
        for pc in [0, 2, 6, 9]:
            struct.pack_into('<4BI', self.memory, at, 0xc7, 0x44, 0x24, 0x20, pc)
            at += 8
            if pc in (0, 6):
                struct.pack_into('<Bi', self.memory, at, 0xe8, 512 - at - 5)
                at += 5
        self.materialized = dict(runtime_functions=[(256, at, 0)])
        struct.pack_into('<3si2sIBi', self.memory, 512, b'\x48\x8d\x15', 1024 - 519,
                         b'\x41\xb8', 257, 0xe9, 768 - 530)
        struct.pack_into('<4IQ', self.memory, 1024, 0x4a534c50, 1, 258, 1, self.base + 1120)
        struct.pack_into('<Q', self.memory, 1104, 516)
        struct.pack_into('<Q', self.memory, 1128, self.base + 2048)
        struct.pack_into('<QII', self.memory, 2064, self.base + 3072, len(units), self.entries[0]['java_hash'])
        struct.pack_into(f'<{len(units)}H', self.memory, 3072, *units)

    def at(self, offset, size):
        return bytes(self.memory[offset:offset+size])

    def virtual_section(self, address, size):
        return dict(flags=0x60000020 if address < 1024 else self.flags)

    def plan(self):
        f = BytesIO()
        with zipfile.ZipFile(f, 'w') as z:
            for name, records in [('bindings', self.aliases), ('canonical', self.entries)]:
                z.writestr(name + '.jsonl', '\n'.join(json.dumps(r) for r in records))
        return L.plan([self.method], self.originals, self.meta, f)

    def verify(self):
        return L.verify(self, self.symbols, self.materialized, self.meta, self.plan())

    def test_repeated_string_and_class_constant(self):
        result = self.verify()
        self.assertEqual([r['PC'] for r in result], [0, 6])
        self.assertTrue(all(r['text_RVA'] == 3072 and r['utf16'] == [0, 0x4e2d] for r in result))

    def traced(self, slot=232):
        header = bytes.fromhex('48 c7 84 24 d0000000 00000000')
        self.memory[256:256+len(header)] = header
        at = 256 + len(header)
        labels = []
        for pc in self.method['emitted_PCs']:
            labels.append(f'boom_m41_body_L{pc}:\n    mov DWORD PTR [rsp+{slot}], {pc}\n')
            marker = (bytes.fromhex('c7 44 24') + bytes([slot]) if slot < 128
                      else bytes.fromhex('c7 84 24') + struct.pack('<i', slot))
            self.memory[at:at+len(marker)] = marker
            at += len(marker)
            struct.pack_into('<I', self.memory, at, pc)
            at += 4
            if pc in (0, 6):
                struct.pack_into('<Bi', self.memory, at, 0xe8, 512 - at - 5)
                at += 5
        self.materialized = dict(runtime_functions=[(256, at, 0)])
        return ''.join(labels)

    def verify_trace(self, assembly):
        return L.verify(self, self.symbols, self.materialized, self.meta, self.plan(), assembly=assembly)

    def test_zeroed_frame_header_needs_the_declared_trace_slot(self):
        for slot in (32, 232):
            with self.subTest(slot=slot):
                assembly = self.traced(slot)
                self.assertRaises(ValueError, self.verify)
                self.assertEqual([x['PC'] for x in self.verify_trace(assembly)], [0, 6])

    def test_missing_or_reordered_pc_is_rejected(self):
        assembly = self.traced()
        for changed in ('', assembly.replace('_L3:', '_L5:'), assembly.replace('232', '236'),
                        assembly.replace('232', '236', 1)):
            with self.assertRaises(ValueError):
                self.verify_trace(changed)

    def test_mismatched_machine_trace_is_rejected(self):
        assembly = self.traced()
        marker = bytes.fromhex('c7 84 24 e8000000 03000000')
        at = self.memory.index(marker)
        self.memory[at+7] = 2
        self.assertRaises(ValueError, self.verify_trace, assembly)

    def test_empty_string_storage(self):
        self.prepare(b'', [])
        self.assertEqual(self.verify()[0]['utf16'], [])
        self.memory[3072] = 1
        self.assertRaises(ValueError, self.verify)

    def test_wrong_or_duplicate_alias(self):
        saved = deepcopy(self.aliases)
        for rows in ([], saved * 2, [dict(saved[0], canonical=258)], [dict(saved[0], symbol='wrong')]):
            with self.subTest(aliases=rows):
                self.aliases = rows
                self.assertRaises(ValueError, self.plan)

    def test_canonical_value_changed(self):
        self.entries[0]['utf16'][1] += 1
        self.assertRaises(ValueError, self.plan)

    def test_original_code_digest_changed(self):
        self.method['Code_SHA256'] = 'a' * 64
        self.assertRaises(ValueError, self.plan)

    def test_missing_binding(self):
        self.method['bindings'].pop()
        self.assertRaises(ValueError, self.plan)

    def test_wrong_caller_or_protocol(self):
        self.method['bindings'][0]['protocol'] = 'java/lang/Class'
        self.assertRaises(ValueError, self.plan)

    def test_changed_call_thunk_pool_and_text(self):
        for at in (265, 515, 521, 525, 526, 1032, 1040, 1104, 1128, 2064, 2072, 2076, 3073):
            with self.subTest(offset=at):
                self.memory[at] ^= 1
                self.assertRaises(ValueError, self.verify)
                self.memory[at] ^= 1

    def test_writable_text_is_rejected(self):
        self.flags |= 0x80000000
        self.assertRaises(ValueError, self.verify)


if __name__ == '__main__':
    unittest.main()
