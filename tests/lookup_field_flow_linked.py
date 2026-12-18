"""Verify a getter's complete object selection and its PC-relative call sites."""
import importlib.util
from pathlib import Path
import struct
import unittest


def load(name):
    path = Path(__file__).resolve().parents[1] / 'scripts' / (name + '.py')
    spec = importlib.util.spec_from_file_location('test_' + name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


PLAN = load('lookup-field-flow-link-plan')
LINKED = load('lookup-field-flow-linked')


class Image:
    def __init__(self):
        self.data = bytearray(4096)

    def at(self, address, size):
        return self.data[address:address + size]

    def virtual_section(self, address, size):
        return dict(flags=0x60000000 if address + size <= len(self.data) else 0)


class FieldCalls(unittest.TestCase):
    def setUp(self):
        self.make_getter(initializes=True)

    def make_getter(self, *, initializes):
        self.image = Image()
        self.slots = [dict(methods=[dict(id=8, name='invoke'), dict(id=9, name='<clinit>')])]
        self.methods = {'invoke': [(1, 'base'), (6, 'offset'), (16, 'initialize'), (26, 'read'), (34, 'cast')],
                        '<clinit>': [(2, 'classData')]}
        if not initializes:
            self.methods['invoke'] = [(1, 'base'), (6, 'offset'), (22, 'read'), (30, 'cast')]
        self.rows, self.symbols, self.ranges = [], {}, []
        self.programs = {}
        section = 2000
        for method, (name, sites) in enumerate(self.methods.items(), 8):
            start = at = section + 300 * (method - 8) + 32
            self.symbols[f'boom_m{method}_body'] = start
            for pc, symbol in sites:
                target = 512 + 16 * len(self.rows)
                self.symbols[symbol] = target
                # A source PC marker, one direct call, and the following PC.
                marker = bytes.fromhex('c7842428010000')
                self.image.data[at:at + 11] = marker + struct.pack('<I', pc)
                at += 11
                self.image.data[at:at + 5] = b'\xe8' + struct.pack('<i', target - (at + 5))
                self.rows.append(dict(method=method, pc=pc, symbol=symbol, offset=at - section,
                                      relative_to_function=at - start))
                at += 5
                self.image.data[at:at + 11] = marker + struct.pack('<I', pc + 3)
                at += 11
            self.programs[method] = [v for pc, _ in sites for v in (pc, pc + 3)]
            self.ranges.append((start, at, 0))
        role = 'derived-hidden-original-Code-template7'
        additions = [dict(role=role, object='code'), dict(role='support', object='class_data')]
        self.plan = dict(verified=True, parent='old', namespace='next', slots=1, template_index=7,
                         ordinary_calls=PLAN.calls(self.slots, self.methods, self.rows),
                         additions=additions, parent_objects=1)
        self.material = dict(verified=True, role=role, runtime_functions=self.ranges,
                             section_bases={'.text$mn': section},
                             all_source_bound_COFF_sections_bytes_relocations_initial_BSS_and_unwind_materialized=True)
        self.build = dict(verified=True, parent='old', namespace='next', added_object_count=2,
                          changed_units=[dict(u, complete_COFF_equal=True) for u in additions],
                          objects=['other', 'code', 'class_data'])

    def verify(self):
        return LINKED.verify(self.image, self.symbols, self.material, self.plan, self.build, self.programs)

    def test_linked_calls_match_both_addresses(self):
        result = self.verify()
        self.assertEqual(len(LINKED.symbols(self.plan)), 8)
        self.assertEqual([r['label'] for r in result], ['base', 'offset', 'initialize', 'read', 'cast', 'classData'])
        self.assertEqual(result[-1]['call_RVA'], self.symbols['boom_m9_body'] + 11)

    def test_short_getter_requires_exact_source_inventory(self):
        self.make_getter(initializes=False)
        with self.assertRaisesRegex(ValueError, 'Incomplete'):
            self.verify()
        self.plan['field_calls'] = [[8, 1, 'base'], [8, 6, 'offset'], [8, 22, 'read'], [8, 30, 'cast'],
                                    [9, 2, 'classData']]
        self.assertEqual([r['label'] for r in self.verify()], ['base', 'offset', 'read', 'cast', 'classData'])
        self.plan['field_calls'][2][1] = 26
        with self.assertRaisesRegex(ValueError, 'original getter'):
            self.verify()

    def test_long_getter_cannot_lose_its_initialization_call(self):
        self.plan['field_calls'] = [[r['method'], r['pc'], r['symbol']] for r in self.rows]
        self.plan['ordinary_calls'].pop(2)
        with self.assertRaisesRegex(ValueError, 'original getter'):
            self.verify()

    def test_exception_status_is_not_a_second_trace(self):
        end = self.ranges[0][1]
        status = bytes.fromhex('c7842478010000')
        for value in (0, 1):
            self.image.data[end:end + 11] = status + struct.pack('<I', value)
            end += 11
        self.ranges[0] = (self.ranges[0][0], end, 0)
        self.assertEqual(self.verify()[0]['frame_pc_slot'], 296)

    def test_duplicate_complete_trace_rejected(self):
        raw = b''.join(bytes.fromhex('c74424') + bytes([slot]) + struct.pack('<I', pc)
                       for slot in (12, 16) for pc in (0, 2, 5))
        with self.assertRaisesRegex(ValueError, 'one complete frame'):
            LINKED.trace_locations(raw, [0, 2, 5])

    def test_corrupt_sequence_between_calls_rejected(self):
        self.programs[8].insert(2, 5)
        with self.assertRaises(ValueError):
            self.verify()

    def test_missing_method_rejected(self):
        del self.programs[9]
        with self.assertRaises(ValueError):
            self.verify()

    def test_swapped_calls_rejected(self):
        self.rows[2], self.rows[3] = self.rows[3], self.rows[2]
        with self.assertRaises(ValueError):
            PLAN.calls(self.slots, self.methods, self.rows)

    def test_no_missing_initializer(self):
        with self.assertRaises(ValueError):
            PLAN.calls(self.slots, self.methods, self.rows[:-1])

    def test_repeated_offset_in_one_method_rejected(self):
        self.rows[1]['relative_to_function'] = self.rows[0]['relative_to_function']
        with self.assertRaises(ValueError):
            PLAN.calls(self.slots, self.methods, self.rows)

    def test_misdirected_call(self):
        self.image.data[2000 + self.rows[3]['offset'] + 1] ^= 1
        with self.assertRaises(ValueError):
            self.verify()

    def test_source_marker_required(self):
        self.image.data[self.symbols['boom_m8_body'] + 7] ^= 1
        with self.assertRaises(ValueError):
            self.verify()

    def test_displaced_object(self):
        self.material['section_bases']['.text$mn'] += 1
        with self.assertRaises(ValueError):
            self.verify()

    def test_offset_agreement_alone_is_insufficient(self):
        self.plan['ordinary_calls'][0]['offset'] += 1
        self.plan['ordinary_calls'][0]['relative_to_function'] += 1
        with self.assertRaisesRegex(ValueError, 'relocation'):
            self.verify()

    def test_diagnostic_image_is_ineligible(self):
        self.build['diagnostic_only'] = True
        with self.assertRaises(ValueError):
            self.verify()

    def test_wrong_class_data_object(self):
        self.build['objects'][2] = 'other_class_data'
        with self.assertRaises(ValueError):
            self.verify()


if __name__ == '__main__':
    unittest.main()
