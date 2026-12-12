"""Synthetic argument, descriptor and GC-map tests without local game files."""
import copy
import importlib.util
from pathlib import Path
import struct
from types import SimpleNamespace
import unittest


def load(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).resolve().parents[1]/'scripts'/(name+'.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


S = load('derived-lambdaform-static-reference-support-source')
LONG = load('derived-lambdaform-static-long-source')
F, R = S.F, S.F.R


class RequestTests(unittest.TestCase):
    def packet(self, name, coder):
        payload = bytes.fromhex('cafebabe00000041 0001')
        encoded = name.encode('utf-16le' if coder else 'ascii')
        record = bytearray(256)
        struct.pack_into('<8I4Q6IQ', record, 0, 0x31515242, 2, 256, 4925, 20, 57, 47313, 30,
                         0, len(payload), 1, 10, 0, 1, 1, 0, 1, 0, len(payload))
        struct.pack_into('<10Q4I', record, 96, 0, 8, 16, 24, 0, len(payload), 0, 1, 10, 32,
                         4925, coder, len(encoded), 1)
        record[192:192+len(encoded)] = encoded
        return record+payload

    def test_narrow_and_wide_name_in_both_profiles(self):
        for name in R.NAMES:
            for coder in (0, 1):
                data, blob = R.decode(self.packet(name, coder))
                self.assertEqual(data['name']['text'], name)
                self.assertEqual(len(blob), data['length'])
                self.assertEqual(data['class_data'], dict(oop=32, type_id=4925))
                self.assertFalse(data['full_game_ready'])

    def test_failure_position_alone_cannot_qualify_a_request(self):
        valid = self.packet(R.NAMES[1], 0)
        for pos in (0, 4, 8, 12, 16, 20, 24, 32, 40, 48, 56, 64, 80, 84, 88, 96, 104, 112,
                    120, 128, 136, 144, 152, 160, 168, 176, 180, 184, 188, 192, 255, 256, 263):
            data = valid.copy()
            data[pos] ^= 1
            with self.subTest(pos=pos), self.assertRaises(ValueError):
                R.decode(data)
        for data in (valid[:100], valid[:-1], valid+b'\0'):
            with self.assertRaises(ValueError):
                R.decode(data)

    def test_aliasing_class_data_and_lookup_is_rejected(self):
        packet = self.packet(R.NAMES[0], 0)
        packet[168:176] = packet[104:112]
        with self.assertRaises(ValueError):
            R.decode(packet)


class StaticReferenceTests(unittest.TestCase):
    def setUp(self):
        self.descriptor = '('+F.OBJECT*2+'I)'+F.OBJECT
        self.code = bytes.fromhex('2a b8 0001 4e 2b 1c 2d c0 0002 b8 0003 b0')
        self.program = list(F.C.I.stream(self.code))
        self.entry = dict(name='invokeStatic', descriptor=self.descriptor)
        self.init = dict(name='<clinit>', descriptor='()V')
        self.body = dict(bytes=self.code, handlers=[], max_stack=3, max_locals=4)
        self.init_body = dict(handlers=[], max_stack=1)
        self.raw = SimpleNamespace(methods=[self.entry, self.init],
                                   code=lambda m: self.body if m is self.entry else self.init_body)

    def test_object_result_keeps_one_live_operand(self):
        shape = F.checked_code(self.raw)
        self.assertEqual(shape['member_local'], 3)
        self.assertEqual(shape['input_reference_locals'], [0, 1])
        self.assertTrue(shape['result_is_GC_reference'])
        self.assertEqual(shape['target_descriptor'], '('+F.OBJECT+'ILjava/lang/invoke/MemberName;)'+F.OBJECT)
        for legacy in (F.BASE, LONG):
            with self.assertRaises(ValueError):
                legacy.entry_parameters(self.descriptor)

    def test_category_two_input_widens_local_but_result_is_one_slot(self):
        program = list(F.C.I.stream(bytes.fromhex('2a b8 0001 3a04 2b 20 1904 c0 0002 b8 0003 b0')))
        shape = F.entry_shape(self.descriptor.replace('I)', 'J)'), program)
        self.assertEqual((shape['member_local'], shape['result_JVM_slots']), (4, 1))
        self.assertEqual(shape['input_reference_locals'], [0, 1])

    def test_reject_scalar_results_and_invalid_return_opcode(self):
        for result in ('J', 'I', 'V', 'D', 'F', 'Ljava/lang/String;'):
            with self.assertRaises(ValueError):
                F.entry_parameters(self.descriptor.split(')')[0]+')'+result)
        for index, opcode in ((1, 182), (4, 32), (-3, 0), (-2, 182), (-1, 172), (-1, 173)):
            changed = copy.deepcopy(self.program)
            changed[index]['opcode'] = opcode
            with self.assertRaises(ValueError):
                F.entry_shape(self.descriptor, changed)

    def test_reject_truncated_stack_local_or_exception_path(self):
        for data, field, value in [(self.body, 'max_stack', 2), (self.body, 'max_locals', 3),
                                   (self.init_body, 'max_stack', 0), (self.init_body, 'handlers', [1]),
                                   (self.body, 'handlers', [1])]:
            before, data[field] = data[field], value
            with self.assertRaises(ValueError):
                F.checked_code(self.raw)
            data[field] = before

    def test_each_pc_checks_operands_and_locals(self):
        fake = SimpleNamespace(N=SimpleNamespace(read=lambda _: dict(original_entry_program=self.program)),
                               entry_parameters=F.entry_parameters, entry_shape=F.entry_shape, require=F.require)
        ns = dict(definition_source=None, slots=[dict(methods=[self.entry])])
        rows = [dict(pc=op['pc'], local_slots=[0, 1] if i < 3 else [0, 1, 3], operand_values=roots)
                for i, (op, roots) in enumerate(zip(self.program, [[], [0], [0], [], [0], [0],
                                                                   [0, 2], [0, 2], [0]]))]
        carrier = dict(slots=[dict(methods=[dict(reference_maps=rows)])])
        S._maps(fake, ns, carrier)
        for index, field, value in ((-1, 'operand_values', []), (-2, 'operand_values', [0, 1, 2]),
                                    (-1, 'local_slots', [0, 1, 2, 3]), (0, 'pc', 1)):
            previous, rows[index][field] = rows[index][field], value
            with self.assertRaises(ValueError):
                S._maps(fake, ns, carrier)
            rows[index][field] = previous


if __name__ == '__main__':
    unittest.main()
