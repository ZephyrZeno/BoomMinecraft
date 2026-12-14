"""Exercise provenance, branch and relocation checks using synthetic class and image data."""
from hashlib import sha256
import importlib.util
from pathlib import Path
import struct
import unittest


spec = importlib.util.spec_from_file_location(
    'boolean_linked', Path(__file__).resolve().parents[1] / 'scripts/original-boolean-return-linked.py')
V = importlib.util.module_from_spec(spec)
spec.loader.exec_module(V)


class BooleanConversion(unittest.TestCase):
    def setUp(self):
        self.members = {
            2: dict(name='intValue', owner='java/lang/Integer', descriptor='()I', interface=False),
            3: dict(name='TRUE', owner='java/lang/Boolean', descriptor='Ljava/lang/Boolean;'),
            4: dict(name='FALSE', owner='java/lang/Boolean', descriptor='Ljava/lang/Boolean;')}
        self.fields = [dict(access=25, name=name, descriptor='Ljava/lang/Boolean;') for name in ('FALSE', 'TRUE')]
        self.bytecode = bytes.fromhex('2b c00001 b60002 990009 b20003 a70006 b20004 b0')
        self.source = V.qualify(self, self.bytecode, self.fields)
        self.labels = {name: 8192 + i * 64 for i, name in enumerate((
            'boom_t1', 'boom_runtime_cast', 'boom_m22', 'boom_class3', 'boom_class_ensure32',
            'boom_s3_0', 'boom_s3_1'))}

    def class_name(self, index):
        return 'java/lang/Integer' if index == 1 else None

    def member(self, index):
        return self.members[index]

    def body(self, near=False):
        buf = bytearray()

        def mark(pc):
            buf.extend(bytes.fromhex('c78424') + struct.pack('<II', 248, pc))

        def ref(op, name):
            buf.extend(bytes.fromhex(op))
            buf.extend(struct.pack('<i', self.labels[name] - 4096 - len(buf) - 4))

        def jump(zero):
            buf.extend(bytes.fromhex(('0f84' if zero else 'e9') if near else ('74' if zero else 'eb')))
            buf.extend(bytes(4 if near else 1))
            return len(buf)

        def resolve(end):
            struct.pack_into('<i' if near else '<b', buf, end - (4 if near else 1), len(buf) - end)

        store = bytes.fromhex('48898424d8000000')

        def field(name):
            ref('488d0d', 'boom_class3')
            ref('e8', 'boom_class_ensure32')
            ref('488b05', name)
            buf.extend(store)

        mark(1)
        ref('4c8d05', 'boom_t1')
        ref('e8', 'boom_runtime_cast')
        mark(4)
        ref('e8', 'boom_m22')
        buf.extend(store)
        mark(7)
        buf.extend(bytes.fromhex('83bc24d800000000'))
        zero = jump(True)
        mark(10)
        field('boom_s3_1')
        mark(13)
        join = jump(False)
        resolve(zero)
        mark(16)
        field('boom_s3_0')
        resolve(join)
        mark(19)
        buf.extend(bytes.fromhex('488b8424d8000000'))
        return bytes(buf)

    def verify(self, body):
        return V.verify(body, 4096, self.labels, self.source, integer_type=1, unbox_uid=22, boolean_class=3,
                        code_sha256=sha256(self.bytecode).hexdigest())

    def test_both_branch_encodings_and_field_order(self):
        for near in (False, True):
            proof = self.verify(self.body(near))
            self.assertLess(proof['zero_branch'], proof['join'])
            self.assertEqual(proof['fields'], dict(TRUE=self.labels['boom_s3_1'], FALSE=self.labels['boom_s3_0']))
            self.assertFalse(proof['execution_inferred'])

    def test_original_control_flow(self):
        for offset in (0, 3, 7, 9, 10, 15, 19):
            damaged = bytearray(self.bytecode)
            damaged[offset] ^= 1
            self.assertRaises(ValueError, V.qualify, self, damaged, self.fields)
        self.members[2]['interface'] = True
        self.assertRaises(ValueError, V.qualify, self, self.bytecode, self.fields)

    def test_field_names_and_access(self):
        self.fields[0]['access'] = 9
        self.assertRaises(ValueError, V.qualify, self, self.bytecode, self.fields)
        self.fields[0]['access'] = 25
        self.members[3]['name'] = 'FALSE'
        self.assertRaises(ValueError, V.qualify, self, self.bytecode, self.fields)

    def test_swapped_relocations(self):
        body = self.body()
        self.labels['boom_s3_0'], self.labels['boom_s3_1'] = self.labels['boom_s3_1'], self.labels['boom_s3_0']
        self.assertRaises(ValueError, self.verify, body)

    def test_branch_polarity_and_stack_slots(self):
        for before, after in [('0f84', '0f85'), ('83bc24d8', '83bc24e0'), ('488b8424d8', '488b8424e0'),
                              ('c78424f8', 'c78424e0'), ('48898424d8', '48898424e0')]:
            body = self.body(True)
            damaged = body.replace(bytes.fromhex(before), bytes.fromhex(after), 1)
            self.assertNotEqual(body, damaged)
            self.assertRaises(ValueError, self.verify, damaged)
        self.assertRaises(ValueError, self.verify, self.body()[:-1])

    def test_wrong_source_hash(self):
        self.source['code_sha256'] = '0' * 64
        self.assertRaises(ValueError, self.verify, self.body())


if __name__ == '__main__':
    unittest.main()
