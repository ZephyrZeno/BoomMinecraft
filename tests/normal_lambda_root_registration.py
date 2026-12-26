"""Verify the generated failure cells and the two complete root enumerations."""
from pathlib import Path
import struct
import tempfile
import unittest

from normal_lambda_package_instance_source import ROOT, load


R = load('test_lambda_roots', ROOT / 'scripts/normal-lambda-root-registration.py')


class LambdaRootRegistration(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(dir=ROOT / '.boom', prefix='failure-root-test-')
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / 'entry.asm'
        self.scope = dict(total_spans=11, selected_spans=1, selected_cells=3)
        self.bank = dict(symbol='boom_test_bank', count=2, kind='strong_oop')
        self.records = [dict(type_id=i, class_id=i, origin={'generated': True},
                             class_failure_root_initial=0, class_initialization_state_initial=0)
                        for i in (21, 22)]
        self.span = dict(self.bank, type_ids=[21, 22])
        self.code = ''.join(f"""EXTERN boom_lambda_failure_root{i}:BYTE
PUBLIC boom_class{i}
boom_class{i} DWORD 0434C4153h,2,0,0
 QWORD OFFSET boom_lambda_initialize{i}
 DWORD {i},0
 QWORD 0,0,0,OFFSET boom_lambda_failure_root{i}
""" for i in (21, 22))
        self.entry = """OPTION CASEMAP:NONE
PUBLIC boom_selected_provider_root_spans
boom_selected_provider_root_spans LABEL QWORD
 QWORD OFFSET boom_original_bank,3
PUBLIC boom_selected_provider_root_span_count
boom_selected_provider_root_span_count QWORD 1
PUBLIC boom_selected_provider_root_cell_count
boom_selected_provider_root_cell_count QWORD 3
.code
boom_provider_native_roots_full_snapshot PROC FRAME
 sub rsp,232
 .allocstack 232
 .endprolog
 mov r10,rcx
 mov r11d,edx
 mov QWORD PTR [rsp+32],r8
"""
        for i, (name, count) in enumerate(R.COFF.STANDARD_SOURCE_SPANS + [R.COFF.PRIMORDIAL_SPAN]):
            self.entry += (f' lea rax,{name}\n mov QWORD PTR [rsp+{48+16*i}],rax\n'
                           f' mov rax,QWORD PTR [{count}]\n mov QWORD PTR [rsp+{56+16*i}],rax\n')
        self.entry += """ lea rax,boom_original_bank
 mov QWORD PTR [rsp+208],rax
 mov QWORD PTR [rsp+216],3
 lea rcx,[rsp+48]
 mov edx,11
 mov r8,r10
 mov r9d,r11d
 call boom_provider_native_roots_snapshot
 add rsp,232
 ret
boom_provider_native_roots_full_snapshot ENDP
main PROC
 ret
main ENDP
END
"""

    def append(self):
        self.path.write_bytes(self.entry.encode('ascii'))
        unit = dict(role='test-entry', assembly=R.ASM.artifact(self.path), object={})
        return R._append(R.ASM.Edit(unit), self.bank, self.scope)

    def test_owning_array_is_one_span(self):
        result = self.append()
        new = result['text']
        self.assertTrue(result['exact_complete_source_inverse'])
        self.assertEqual(R.SCOPE.selected_spans(new), [('boom_original_bank', 3), ('boom_test_bank', 2)])
        self.assertEqual(result['detail']['selected_cells'], 5)
        self.assertEqual(result['detail']['total_spans'], 12)
        self.assertIn(' sub rsp,248\n .allocstack 248\n', new)
        self.assertIn(' mov QWORD PTR [rsp+232],2\n', new)
        self.assertIn(' add rsp,248\n ret\n', new)
        self.assertTrue(new.endswith('main PROC\n ret\nmain ENDP\nEND\n'))

    def large_snapshot(self, total):
        roots = [dict(symbol=f'boom_bank{i}', count=1, kind='strong_oop') for i in range(total - 10)]
        exports = {s for pair in R.COFF.STANDARD_SOURCE_SPANS + [R.COFF.PRIMORDIAL_SPAN] for s in pair}
        # Only the physical directory is supplied here. Exercise the real snapshot emitter.
        from unittest.mock import patch
        directory = ('PUBLIC boom_selected_provider_root_spans\nboom_selected_provider_root_spans LABEL QWORD\n'
                     + ''.join(f" QWORD OFFSET {item['symbol']},1\n" for item in roots)
                     + 'PUBLIC boom_selected_provider_root_span_count\n'
                     + f'boom_selected_provider_root_span_count QWORD {len(roots)}\n'
                     + 'PUBLIC boom_selected_provider_root_cell_count\n'
                     + f'boom_selected_provider_root_cell_count QWORD {len(roots)}\n')
        with patch.object(R.COFF, 'directory_assembly', return_value=(directory, set())):
            emitted, _ = R.COFF.complete_consumer_assembly(roots, source_exports=exports)
        self.entry = 'OPTION CASEMAP:NONE\n' + emitted + 'END\n'
        self.scope = dict(total_spans=total, selected_spans=len(roots), selected_cells=len(roots))

    def test_first_page_crossing_and_second_append(self):
        self.large_snapshot(252)
        self.assertNotIn('test BYTE PTR [rsp-', self.entry)
        first = self.append()
        self.assertIn(' test BYTE PTR [rsp-4096],0\n test BYTE PTR [rsp-4104],0\n'
                      ' sub rsp,4104\n .allocstack 4104\n .endprolog\n', first['text'])
        self.assertEqual(first['detail']['selected_cells'], 244)
        self.entry = first['text']
        self.bank = dict(self.bank, symbol='boom_second_bank')
        self.scope = dict(total_spans=253, selected_spans=243, selected_cells=244)
        second = self.append()
        self.assertTrue(second['exact_complete_source_inverse'])
        self.assertNotIn('[rsp-4104]', second['text'])
        self.assertIn(' test BYTE PTR [rsp-4120],0\n sub rsp,4120\n', second['text'])

    def test_missing_or_reordered_page_access_is_rejected(self):
        self.large_snapshot(509)
        original = self.entry
        self.assertIn(' test BYTE PTR [rsp-4096],0\n test BYTE PTR [rsp-8192],0\n'
                      ' test BYTE PTR [rsp-8200],0\n', original)
        for wrong in ('', ' test BYTE PTR [rsp-4096],0\n', ' test BYTE PTR [rsp-8200],0\n'):
            self.entry = original.replace(' test BYTE PTR [rsp-8192],0\n', wrong)
            self.assertRaises(ValueError, self.append)

    def test_largest_supported_snapshot_has_bounded_prologue(self):
        frame = 56 + 16 * 4095
        allocation = R.SCOPE.snapshot_allocation(frame)
        self.assertEqual(allocation.count('test BYTE PTR'), 17)
        self.assertRaises(ValueError, R.SCOPE.snapshot_allocation, frame + 16)
        self.assertRaises(ValueError, R.SCOPE.snapshot_allocation, 4096)

    def test_adjacent_aliases_have_distinct_offsets(self):
        aliases = R._aliases(self.records, self.span, self.code)
        self.assertEqual([(r['symbol'], r['offset_cells']) for r in aliases],
                         [('boom_lambda_failure_root21', 0), ('boom_lambda_failure_root22', 1)])

    def test_wrong_alias_and_initializer(self):
        for key in ('OFFSET boom_lambda_failure_root21', 'OFFSET boom_lambda_initialize21'):
            with self.subTest(symbol=key):
                self.assertRaises(ValueError, R._aliases, self.records, self.span,
                                  self.code.replace(key, key[:-2] + '22'))

    def test_class_order_and_count_are_significant(self):
        for span in (dict(self.span, count=1), dict(self.span, type_ids=[22, 21])):
            self.assertRaises(ValueError, R._aliases, self.records, span, self.code)

    def test_disallows_seeded_failure(self):
        self.records[0]['class_failure_root_initial'] = 1
        self.assertRaises(ValueError, R._aliases, self.records, self.span, self.code)

    def test_stale_linked_counts(self):
        for key in self.scope:
            self.scope[key] += 1
            self.assertRaises(ValueError, self.append)
            self.scope[key] -= 1

    def test_no_duplicate_registration(self):
        self.entry = self.append()['text']
        self.scope.update(total_spans=12, selected_spans=2, selected_cells=5)
        self.assertRaises(ValueError, self.append)

    def test_wrong_dynamic_bank_rejected(self):
        self.entry = self.entry.replace('boom_java_properties_root_count', 'boom_java_class_root_count')
        self.assertRaises(ValueError, self.append)

    def test_corrupt_count_store_rejected(self):
        self.entry = self.entry.replace('[rsp+216],3', '[rsp+216],2')
        self.assertRaises(ValueError, self.append)

    def test_mismatched_stack_unwind_rejected(self):
        self.entry = self.entry.replace('.allocstack 232', '.allocstack 216')
        self.assertRaises(ValueError, self.append)


class LinkedFailureBank(unittest.TestCase):
    base = 0x140000000

    def configure(self, count):
        self.memory = bytearray(2048)
        self.ids = list(range(21, 21 + count))
        self.namespace = dict(old_type_capacity=21, type_capacity=21 + count,
                              new_normal_additions=[dict(type_id=i) for i in self.ids],
                              new_failure_root_spans=[dict(symbol='bank', type_ids=self.ids, count=count)])
        self.spans = [('old', 2), ('bank', count)]
        self.symbols = dict(old=240, bank=256, boom_selected_provider_root_spans=32,
                            boom_selected_provider_root_span_count=64, boom_selected_provider_root_cell_count=72)
        struct.pack_into('<6Q', self.memory, 32, self.base + 240, 2, self.base + 256, count, 2, 2 + count)
        for index, cid in enumerate(self.ids):
            header, cell = 512 + 64 * index, 256 + 8 * index
            self.symbols[f'boom_lambda_failure_root{cid}'] = cell
            self.symbols[f'boom_class{cid}'] = header
            struct.pack_into('<I', self.memory, header + 24, cid)
            struct.pack_into('<Q', self.memory, header + 56, self.base + cell)

    def at(self, rva, size):
        return self.memory[rva:rva + size]

    def initial_zero(self, rva, size):
        return self.at(rva, size) == bytes(size)

    def verify(self):
        return R.verify_linked(self, self.symbols, self.namespace, self.spans)

    def test_size_follows_class_count(self):
        for n in (1, 2, 3, 11):
            with self.subTest(count=n):
                self.configure(n)
                report = self.verify()
                self.assertEqual((report['bytes'], report['directory_index'], report['type_ids']),
                                 (n * 8, 1, self.ids))

    def test_last_cell_must_be_empty(self):
        self.configure(3)
        self.memory[279] = 1
        self.assertRaises(ValueError, self.verify)

    def test_stale_directory_counters_and_lengths(self):
        for offset, wrong in ((48, self.base + 248), (56, 1), (64, 1), (72, 3)):
            with self.subTest(offset=offset):
                self.configure(3)
                struct.pack_into('<Q', self.memory, offset, wrong)
                self.assertRaises(ValueError, self.verify)

    def test_repeated_or_shifted_failure_pointer(self):
        self.configure(3)
        struct.pack_into('<Q', self.memory, 640 + 56, self.base + 264)
        self.assertRaises(ValueError, self.verify)
        self.symbols['boom_lambda_failure_root23'] = 264
        self.assertRaises(ValueError, self.verify)

    def test_wrong_class_owns_the_cell(self):
        self.configure(3)
        struct.pack_into('<I', self.memory, 576 + 24, 23)
        self.assertRaises(ValueError, self.verify)

    def test_other_root_cannot_cover_first_cell(self):
        self.configure(3)
        self.symbols['old'] = 248
        struct.pack_into('<Q', self.memory, 32, self.base + 248)
        self.assertRaises(ValueError, self.verify)

    def test_missing_class_or_reordered_namespace(self):
        self.configure(3)
        self.namespace['new_normal_additions'].pop()
        self.assertRaises(ValueError, self.verify)
        self.configure(3)
        self.ids.reverse()
        self.assertRaises(ValueError, self.verify)


if __name__ == '__main__':
    unittest.main()
