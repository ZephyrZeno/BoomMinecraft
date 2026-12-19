"""Synthetic class and x64 fixture for a predicate over two enum constants."""
from copy import deepcopy
import hashlib
from struct import pack, pack_into
from types import SimpleNamespace
import unittest

from original_static_lambda import load


LINK = load('original-enum-membership-linked')


class EnumMembership(unittest.TestCase):
    def setUp(self):
        self.constants = {8: dict(owner='demo/Color', name='RED', descriptor='Ldemo/Color;'),
                          9: dict(owner='demo/Color', name='BLUE', descriptor='Ldemo/Color;')}
        fields = [dict(name=name, descriptor='Ldemo/Color;', access=0x4019)
                  for name in ('RED', 'GREEN', 'BLUE')]
        self.body = dict(bytes=bytes.fromhex('2ab20008 a5000a 2ab20009 a60007 04a70004 03ac'),
                         handlers=[], max_stack=2, max_locals=1)
        record = dict(access=1, name='primary', descriptor='()Z')
        self.raw = SimpleNamespace(name='demo/Color', fields=fields, member=self.constants.__getitem__,
                                   methods=[record], code=lambda record: self.body)
        self.method = dict(record, UID=42, Class=3, declared_slot=0, max_stack=2, max_locals=1,
                           original_handlers=[], Code_hex=self.body['bytes'].hex(),
                           Code_SHA256=hashlib.sha256(self.body['bytes']).hexdigest(),
                           emitted_PCs=[0, 1, 4, 7, 8, 11, 14, 15, 18, 19])
        self.symbols = dict(boom_m42=98, boom_m42_body=100, boom_s3_0=1024, boom_s3_2=1040,
                            boom_exception_materialize=2000, boom_trace_pool=3000, boom_trace_leave=4000)
        buf = self.buf = bytearray(98)
        buf.extend(b'\xeb\x00')
        self.sites, labels, jumps = {}, {}, []

        def emit(code, tag=None):
            if tag:
                self.sites[tag] = len(buf)
            buf.extend(bytes.fromhex(code))

        def rel(code, name):
            emit(code)
            self.sites[name] = len(buf)
            buf.extend(pack('<i', self.symbols[name]-len(buf)-4))

        def mark(pc):
            labels[pc] = len(buf)
            emit('c78424 f0000000')
            buf.extend(pack('<I', pc))

        def branch(opcode, target):
            emit(opcode)
            jumps.append((len(buf), target))
            buf.append(0)

        emit('488b942410010000 488b02 48898424c0000000', 'receiver')
        for offset, label in ((0, 'boom_s3_0'), (7, 'boom_s3_2')):
            mark(offset)
            emit('488b8424c0000000 48898424c8000000', 'load' + str(offset))
            mark(offset + 1)
            rel('488b05', label)
            emit('48898424d0000000')
            mark(offset + 4)
            emit('488b8424c8000000 483b8424d0000000', 'compare' + str(offset))
            branch('74' if offset == 0 else '75', 14 if offset == 0 else 18)
        mark(14)
        emit('48c7c001000000 48898424c8000000', 'true')
        mark(15)
        branch('eb', 19)
        mark(18)
        emit('48c7c000000000 48898424c8000000', 'false')
        mark(19)
        emit('8b8424c8000000 83e001 eb0c 488b4c2430', 'return')
        rel('e8', 'boom_exception_materialize')
        emit('33c0 4889842408010000')
        rel('488d0d', 'boom_trace_pool')
        emit('488d9424d8000000 4c8b442430')
        rel('e8', 'boom_trace_leave')
        emit('488b842408010000 4c8b542430 41ff4a0c', 'restore')
        for at, target in jumps:
            pack_into('<b', buf, at, labels[target] - at - 1)
            self.sites['to' + str(target)] = at
        self.material = dict(runtime_functions=[(100, len(buf), 0)])
        self.asm = ''.join(f'boom_m42_body_L{pc}:\n    mov DWORD PTR [rsp+240], {pc}\n' for pc in labels)
        self.image = SimpleNamespace(at=lambda p, n: bytes(buf[p:p+n]),
                                     virtual_section=lambda p, n: dict(flags=0x80000000 if p >= 1024 else 0x20000000))

    def verify(self):
        return LINK.verify(self.image, self.symbols, self.material, self.method, self.asm, self.raw)

    def test_two_distinct_declared_slots(self):
        result = self.verify()
        self.assertEqual([(r['PC'], r['index'], r['cell_RVA']) for r in result['fields']],
                         [(1, 0, 1024), (8, 2, 1040)])
        self.assertEqual(result['return_RVA'], self.sites['return'])
        self.assertFalse(result['execution_inferred'])

    def test_wrong_constant_or_flags(self):
        self.raw.fields[0]['access'] = 0x19
        self.assertRaises(ValueError, self.verify)
        self.raw.fields[0]['access'] = 0x4019
        self.constants[9] = deepcopy(self.constants[8])
        self.assertRaises(ValueError, self.verify)
        self.constants[9]['owner'] = 'other/Color'
        self.assertRaises(ValueError, self.verify)

    def test_original_branch_cannot_be_inverted(self):
        code = self.body['bytes'].replace(b'\xa5', b'\xa6')
        self.body['bytes'] = code
        self.method.update(Code_hex=code.hex(), Code_SHA256=hashlib.sha256(code).hexdigest())
        self.assertRaises(ValueError, self.verify)

    def test_wrong_slot_or_writable_section(self):
        self.symbols['boom_s3_2'] = 1024
        self.assertRaises(ValueError, self.verify)
        self.symbols['boom_s3_2'] = 1040
        self.image.virtual_section = lambda p, n: dict(flags=0x20000000)
        self.assertRaises(ValueError, self.verify)

    def test_linked_bytes_must_match_every_branch_and_operand(self):
        for name, at in self.sites.items():
            with self.subTest(name=name):
                self.buf[at] ^= 1
                self.assertRaises(ValueError, self.verify)
                self.buf[at] ^= 1

    def test_wrong_frame_or_trace(self):
        self.material['runtime_functions'].append((100, 200, 0))
        self.assertRaises(ValueError, self.verify)
        self.material['runtime_functions'].pop()
        self.asm = self.asm.replace('L11:', 'L12:')
        self.assertRaises(ValueError, self.verify)

    def test_different_method(self):
        self.method['Code_SHA256'] = '0' * 64
        self.assertRaises(ValueError, self.verify)
