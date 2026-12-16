"""Typed call recovery uses per-occurrence PCs and real section-relative call offsets."""
import copy
import unittest

from lookup_field_flow_linked import load


REVIEW = load('lookup-typed-call-review')


class SourceOccurrences(unittest.TestCase):
    def setUp(self):
        program = [dict(pc=pc, opcode=182, operand=dict(Constant=cp))
                   for pc, cp in [(4, 7), (20, 7), (33, 11)]]
        self.proof = dict(entry_shape=dict(program=program, invoke_PCs=[4, 20, 33]),
                          original_initializer_program=[dict(pc=3, opcode=184, operand=dict(Constant=9))],
                          classdata_constant=9, classdata_member=dict(method=47111))
        # The slot table need not be ordered like the original bytecode.
        self.slot = dict(definition=dict(runtime_type_id=6),
                         call_sites=[dict(constant=cp, caller_type_id=6, mode=2, source_opcode=182,
                                          label=f'boom_derived_basic_6_{cp}') for cp in [11, 7]])

    def test_repeated_cp_and_initializer(self):
        calls, init = REVIEW.source_calls(self.proof, self.slot)
        self.assertEqual(calls, [(4, 'boom_derived_basic_6_7'), (20, 'boom_derived_basic_6_7'),
                                 (33, 'boom_derived_basic_6_11')])
        self.assertEqual(init, [(3, 'boom_m47111')])

    def test_incomplete_source(self):
        self.proof['entry_shape']['invoke_PCs'].pop()
        with self.assertRaises(ValueError):
            REVIEW.source_calls(self.proof, self.slot)

    def test_wrong_owner_or_duplicate_constant(self):
        for key, value in [('caller_type_id', 5), ('constant', 7), ('label', 'boom_derived_basic_5_11'),
                           ('source_opcode', 184), ('mode', 1)]:
            slot = copy.deepcopy(self.slot)
            slot['call_sites'][0][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                REVIEW.source_calls(self.proof, slot)

    def test_rejects_foreign_initializer(self):
        self.proof['classdata_constant'] = 8
        with self.assertRaises(ValueError):
            REVIEW.source_calls(self.proof, self.slot)


class AssemblyLabels(unittest.TestCase):
    name = 'boom_m46_body'
    assembly = """boom_m46_body PROC FRAME
    call boom_java_stack_guard
boom_m46_body_L0:
    call boom_runtime_cast
boom_m46_body_L2:
    call boom_derived_basic_6_11
boom_m46_body_L20:
    call boom_derived_basic_6_7
boom_m46_body ENDP
"""

    def test_complete_labels_with_helpers(self):
        self.assertEqual(REVIEW.assembly_calls(self.assembly, self.name, [0, 2, 20]),
                         [(2, 'boom_derived_basic_6_11'), (20, 'boom_derived_basic_6_7')])

    def test_wrong_or_duplicate_labels(self):
        for change in ('L20:', 'L1:', ''):
            with self.subTest(change=change), self.assertRaises(ValueError):
                REVIEW.assembly_calls(self.assembly.replace('L2:', change), self.name, [0, 2, 20])

    def test_duplicate_procedure(self):
        with self.assertRaises(ValueError):
            REVIEW.assembly_calls(self.assembly * 2, self.name, [0, 2, 20])


class RelocationOffsets(unittest.TestCase):
    def setUp(self):
        self.symbol = 'boom_derived_basic_6_7'
        self.raw = bytearray(30)
        self.raw[10] = self.raw[20] = 0xe8
        self.rows = [(5, 4, '00000000', ('boom_trace_enter', 0, 0)),
                     (11, 4, '00000000', (self.symbol, 0, 0)), (21, 4, '00000000', (self.symbol, 0, 0))]
        self.section = dict(raw=self.raw, relocations=self.rows)

    def recover(self, start=4, end=25):
        return REVIEW.relocations(self.section, start, end, 46, [(4, self.symbol), (20, self.symbol)])

    def test_function_and_section_offsets(self):
        calls = self.recover()
        self.assertEqual([(row['pc'], row['offset'], row['relative_to_function']) for row in calls],
                         [(4, 10, 6), (20, 20, 16)])

    def test_call_crossing_boundary(self):
        for start, end in ((11, 25), (4, 24), (4, 31)):
            with self.subTest(start=start, end=end), self.assertRaises(ValueError):
                self.recover(start, end)

    def test_unexpected_or_missing_site(self):
        self.rows.append((22, 4, '00000000', ('boom_m17', 0, 0)))
        with self.assertRaises(ValueError):
            self.recover()
        del self.rows[-2:]
        with self.assertRaises(ValueError):
            self.recover()

    def test_wrong_opcode_or_patched_addend(self):
        for offset in (10, 11, 24):
            self.raw[offset] ^= 1
            with self.subTest(offset=offset), self.assertRaises(ValueError):
                self.recover()
            self.raw[offset] ^= 1

    def test_unsorted_or_foreign_relocation(self):
        original = self.rows[1]
        for index, value in [(0, 21), (1, 5), (2, '01000000'), (3, (self.symbol, 0, 1)),
                             (3, ('boom_m47111', 0, 0))]:
            row = list(original)
            row[index] = value
            self.rows[1] = tuple(row)
            with self.subTest(index=index, value=value), self.assertRaises(ValueError):
                self.recover()


if __name__ == '__main__':
    unittest.main()
