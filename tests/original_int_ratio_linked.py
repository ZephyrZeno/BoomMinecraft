"""Reject changes to operand slots, conversions and the double return in field-based ratios."""
from hashlib import sha256
import struct
import unittest

from management_library import load


R = load('original-int-ratio-linked')


class Ratio(unittest.TestCase):
    def setUp(self):
        code = bytes.fromhex('1b 87 2a b4 00 04 87 6f af')
        self.method = dict(UID=5, descriptor='(I)D', access=1, max_locals=2, max_stack=4,
                           original_handlers=[], bindings=[], emitted_PCs=[0, 1, 2, 3, 6, 7, 8],
                           Code_hex=code.hex(), Code_SHA256=sha256(code).hexdigest())
        self.field = dict(caller=5, PC=3, end_PC=6, opcode=180, constant=4, field=dict(descriptor='I'),
                          reference=False, storage_bytes=4)
        self.proof = dict(UID=5, code=self.method['Code_SHA256'], fields=[self.field], static=[], types=[])
        # The field helper itself is checked separately by the typed read verifier.
        self.blocks = {
            0: '488b8424 c8000000 48898424 d0000000',
            1: '8b8424 d0000000 f20f2ac0 66480f7ec0 48898424 d0000000',
            2: '488b8424 c0000000 48898424 d8000000',
            3: '488b8c24 d8000000',
            6: '8b8424 d8000000 f20f2ac0 66480f7ec0 48898424 d8000000',
            7: 'f20f108424 d0000000 f20f108c24 d8000000 f20f5ec1 66480f7ec0 48898424 d0000000',
            8: '488b8424 d0000000 eb0c',
        }
        self.handler = '488b4c2430 e800000000 33c0 48898424 20010000'

    def check(self):
        body, labels = bytearray(), []
        for pc, text in self.blocks.items():
            labels.append(f'boom_m5_body_L{pc}:\n mov DWORD PTR [rsp+264], {pc}\n')
            marker = bytes.fromhex('c78424 08010000') + struct.pack('<I', pc)
            body.extend(marker + bytes.fromhex(text))
        throw = len(body)
        body.extend(bytes.fromhex(self.handler))
        spans = R.READ.STEPS._trace(body, 5, list(self.blocks), ''.join(labels))
        R._source(self.method, self.proof)
        R._arithmetic(body, spans, throw, marker)

    def test_signed_ratio(self):
        self.check()

    def test_wrong_constant_pool_entry(self):
        self.field['constant'] = 5
        self.assertRaisesRegex(ValueError, 'resolved field', self.check)

    def test_source_operator_changed_even_with_consistent_hash(self):
        code = bytes.fromhex(self.method['Code_hex'].replace('6f', '6b'))
        self.method.update(Code_hex=code.hex(), Code_SHA256=sha256(code).hexdigest())
        self.proof['code'] = self.method['Code_SHA256']
        self.assertRaisesRegex(ValueError, 'division', self.check)

    def test_slot_or_conversion_changed(self):
        for pc, before, after in [(0, 'c800', 'c000'), (1, 'f20f', 'f30f'),
                                  (2, 'c000', 'c800'), (3, 'd800', 'd000'), (6, '2ac0', '2ac1')]:
            with self.subTest(pc=pc):
                original = self.blocks[pc]
                self.blocks[pc] = original.replace(before, after)
                self.assertRaises(ValueError, self.check)
                self.blocks[pc] = original

    def test_reversed_division(self):
        self.blocks[7] = self.blocks[7].replace('8424 d0', '8424 d8', 1).replace('8c24 d8', '8c24 d0')
        self.assertRaisesRegex(ValueError, 'operand order', self.check)

    def test_return_cannot_enter_exception_path(self):
        self.blocks[8] = self.blocks[8].replace('eb0c', 'eb00')
        self.assertRaisesRegex(ValueError, 'exception handling', self.check)

    def test_exception_clears_result(self):
        self.handler = self.handler.replace('33c0', '9090')
        self.assertRaisesRegex(ValueError, 'double result', self.check)
