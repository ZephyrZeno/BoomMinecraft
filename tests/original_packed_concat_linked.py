"""Regression cases for repeated concat constants in a mixed original method pack."""
import importlib.util
from pathlib import Path
import struct
import unittest

import original_packed_dispatch as fixtures


_spec = importlib.util.spec_from_file_location(
    'packed_concat', Path(__file__).resolve().parents[1] / 'scripts/original-packed-concat-linked.py')
LINK = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(LINK)


class ConcatPositions(unittest.TestCase):
    def setUp(self):
        self.label = 'boom_batch_call_7_258_186'
        binding = dict(label=self.label, kind='invokedynamic', caller_class=7, caller_method=1,
                       constant=258, descriptor='()Ljava/lang/String;', opcode=186)
        self.site = dict(binding, caller_methods=[1, 9], class_sha256='abc', diagnostic=None)
        self.sites = {self.label: self.site}
        self.method = dict(UID=1, Class=7, Class_SHA256='abc', emitted_PCs=[0, 5, 8, 13],
                           Code_hex='ba01020000b60004ba01020000b0',
                           bindings=[binding, dict(kind='virtual_dispatch'), dict(binding)])
        self.steps = [
            dict(caller=1, PC=pc, end_PC=pc + 5, label=self.label, opcode=186,
                 kind='invokedynamic', operand={'Constant': 258}) for pc in (0, 8)]
        self.steps.insert(1, dict(caller=1, PC=5, end_PC=8, opcode=182,
                                  label='boom_batch_call_7_4_182', kind='virtual-dispatch'))

    def check(self):
        return LINK._concat_steps([self.method], self.steps, self.sites)

    def test_two_instructions_one_recipe(self):
        self.assertEqual([r['PC'] for r in self.check()], [0, 8])

    def test_dropped_repeated_instruction(self):
        self.steps.pop()
        self.assertRaisesRegex(ValueError, 'coverage', self.check)

    def test_one_binding_cannot_cover_both_instructions(self):
        self.method['bindings'].pop()
        self.assertRaisesRegex(ValueError, 'Missing concat binding', self.check)

    def test_constant_pool_index_in_code(self):
        self.method['Code_hex'] = self.method['Code_hex'].replace('0102', '0201', 1)
        self.assertRaisesRegex(ValueError, 'instruction', self.check)

    def test_reserved_bytes_must_be_zero(self):
        self.method['Code_hex'] = self.method['Code_hex'].replace('0000', '0001', 1)
        self.assertRaisesRegex(ValueError, 'instruction', self.check)

    def test_unemitted_pc(self):
        self.method['emitted_PCs'].remove(8)
        self.assertRaisesRegex(ValueError, 'instruction', self.check)

    def test_colliding_position(self):
        self.steps[1]['PC'] = 0
        self.assertRaisesRegex(ValueError, 'position', self.check)

    def test_foreign_recipe(self):
        self.site['caller_methods'] = [9]
        self.assertRaisesRegex(ValueError, 'binding', self.check)

    def test_class_source_changed(self):
        self.method['Class_SHA256'] = 'def'
        self.assertRaisesRegex(ValueError, 'binding', self.check)

    def test_concat_disguised_as_dispatch(self):
        self.steps[0]['kind'] = 'virtual-dispatch'
        self.assertRaisesRegex(ValueError, 'kind', self.check)

    def test_unreferenced_pool(self):
        self.sites['other'] = dict(self.site, label='other')
        self.assertRaisesRegex(ValueError, 'coverage', self.check)

    def test_object_must_cover_concat_and_direct_relocations_together(self):
        case = fixtures.MixedObject()
        case.setUp()
        case.symbols[self.label] = 400
        case.moves.append((31, 4, 4, (self.label,)))
        case.raw[30] = struct.pack('<Bi', 0xe8, 0)
        case.linked[130] = struct.pack('<Bi', 0xe8, 265)
        calls = case.calls + [dict(self.steps[0], call_RVA=130)]
        check = LINK.PACKED._check_targets
        self.assertEqual(check(case.image, case.symbols, case.coff, calls), [110])
        self.assertRaisesRegex(ValueError, 'Unclaimed', check, case.image, case.symbols, case.coff, case.calls)
        case.linked[130] = struct.pack('<Bi', 0xe8, 165)
        self.assertRaisesRegex(ValueError, 'target', check, case.image, case.symbols, case.coff, calls)
