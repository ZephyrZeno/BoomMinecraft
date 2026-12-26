"""Negative and positive checks for linked Win64 setter instructions."""
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import struct
import unittest


spec = spec_from_file_location('setter_link', Path(__file__).resolve().parents[1]
                               / 'scripts/original-fluent-setters-linked.py')
V = module_from_spec(spec)
spec.loader.exec_module(V)


def rel32(destination, after):
    return struct.pack('<i', destination - after)


class LinkedSetters(unittest.TestCase):
    def setUp(self):
        self.site = dict(field=dict(descriptor='Z'), storage_bytes=1, reference=False, PC=2)
        self.start = bytes.fromhex('488b8c24c8000000 488b542430 e801000000 4c8b542430 41833a00 7412'
                                   ' 41c7420402000000 41c742080b000000 eb41 4c8bd8 488b8424d0000000')
        self.boolean = bytes.fromhex('83e001 418803')
        self.save = bytes.fromhex('48898424d0000000')

    def check(self, body, site=None):
        return V._store(body, 11, site or self.site, 200, 208, 112)

    def test_near_exception_jump(self):
        before, after = self.start.split(bytes.fromhex('eb41'))
        before = before.replace(bytes.fromhex('7412'), bytes.fromhex('7415'))
        body = before + bytes.fromhex('e9') + rel32(112, len(before) + 5) + after + self.boolean
        self.assertEqual(self.check(body), 13)
        with self.assertRaises(ValueError):
            self.check(body.replace(bytes.fromhex('e93e000000'), bytes.fromhex('e9feffffff')))

    def test_mask_and_width(self):
        self.assertEqual(self.check(self.start + self.boolean), 13)
        for bad in ('418803', '83e002418803', '83e001418903', '83e001498903'):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                self.check(self.start + bytes.fromhex(bad))

    def test_float_is_not_a_reference(self):
        site = dict(self.site, field=dict(descriptor='F'), storage_bytes=4)
        self.assertEqual(self.check(self.start + bytes.fromhex('418903'), site), 13)
        with self.assertRaises(ValueError):
            self.check(self.start + bytes.fromhex('498903'), site)

    def test_reference_width(self):
        site = dict(self.site, field=dict(descriptor='Lp/Tag;'), storage_bytes=8, reference=True)
        self.assertEqual(self.check(self.start + bytes.fromhex('498903'), site), 13)
        with self.assertRaises(ValueError):
            self.check(self.start + bytes.fromhex('498903'), dict(site, reference=False))

    def test_writes_are_position_specific(self):
        body = self.start + self.boolean
        for index in (4, 9, 13, 19, 27, 28, 33, 41, 46, 53):
            corrupt = bytearray(body)
            corrupt[index] ^= 1
            with self.subTest(index=index), self.assertRaises(ValueError):
                self.check(corrupt)

    def test_boolean_constant(self):
        block = bytes.fromhex('48c7c001000000') + self.save
        V._value(block, 0, {}, dict(value_opcode=4), 208)
        with self.assertRaises(ValueError):
            V._value(block, 0, {}, dict(value_opcode=3), 208)

    def test_boolean_argument(self):
        source = dict(value_opcode=27, field=dict(descriptor='Z'))
        block = bytes.fromhex('488b8424c8000000') + self.save
        V._value(block, 0, {}, source, 208)
        with self.assertRaises(ValueError):
            V._value(bytes.fromhex('488b8424c0000000') + self.save, 0, {}, source, 208)
        with self.assertRaises(ValueError):
            V._value(block, 0, {}, dict(source, field=dict(descriptor='F')), 208)

    def test_argument_slot(self):
        for op in (35, 43):
            V._value(bytes.fromhex('488b8424c8000000') + self.save, 0, {}, dict(value_opcode=op), 208)
            with self.assertRaises(ValueError):
                V._value(bytes.fromhex('488b8424c0000000') + self.save, 0, {}, dict(value_opcode=op), 208)

    def test_static_reference_keeps_class_initialization(self):
        pc = 512
        symbols = dict(owner=1320, boom_class_ensure32=256, field=1512)
        source = dict(value_opcode=178, static_class='owner', static_field='field')
        block = (bytes.fromhex('488d0d') + rel32(1320, pc + 7)
                 + bytes.fromhex('488b542430e8') + rel32(256, pc + 17)
                 + bytes.fromhex('85c07402eb10 488b05') + rel32(1512, pc + 30) + self.save)
        V._value(block, pc, symbols, source, 208)
        for key in symbols:
            wrong = dict(symbols)
            wrong[key] += 4
            with self.subTest(key=key), self.assertRaises(ValueError):
                V._value(block, pc, wrong, source, 208)
