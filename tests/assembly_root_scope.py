"""Check assembly root tables against the current linked counters."""
import importlib.util
from pathlib import Path
import unittest


path = Path(__file__).resolve().parents[1] / 'scripts/assembly-root-scope.py'
spec = importlib.util.spec_from_file_location('root_scope', path)
R = importlib.util.module_from_spec(spec)
spec.loader.exec_module(R)


class RootScope(unittest.TestCase):
    def setUp(self):
        self.entry = """boom_selected_provider_root_spans LABEL QWORD
 QWORD OFFSET first,1
 QWORD OFFSET second,3
PUBLIC boom_selected_provider_root_span_count
boom_selected_provider_root_span_count QWORD 2
boom_selected_provider_root_cell_count QWORD 4
boom_provider_native_roots_full_snapshot PROC FRAME
 sub rsp,120
 .allocstack 120
 .endprolog
 mov r10,rcx
 mov r11d,edx
 mov QWORD PTR [rsp+32],r8
 lea rax,boom_probe_static_roots
 mov QWORD PTR [rsp+48],rax
 mov rax,QWORD PTR [boom_probe_static_root_count]
 mov QWORD PTR [rsp+56],rax
 lea rax,boom_java_class_roots
 mov QWORD PTR [rsp+64],rax
 mov rax,QWORD PTR [boom_java_class_root_count]
 mov QWORD PTR [rsp+72],rax
 lea rax,first
 mov QWORD PTR [rsp+80],rax
 mov QWORD PTR [rsp+88],1
 lea rax,second
 mov QWORD PTR [rsp+96],rax
 mov QWORD PTR [rsp+104],3
 lea rcx,[rsp+48]
 mov edx,4
 mov r8,r10
 mov r9d,r11d
 call boom_provider_native_roots_snapshot
 add rsp,120
 ret
boom_provider_native_roots_full_snapshot ENDP
"""
        self.linked = dict(boom_selected_provider_root_span_count=2,
                           boom_selected_provider_root_cell_count=4,
                           boom_probe_static_root_count=70, boom_java_class_root_count=90)

    def read(self):
        return R.read_scope(self.entry, 'boom_probe_static_root_count QWORD 70\n',
                            'boom_java_class_root_count QWORD 90\n', self.linked)

    def test_all_counts_from_current_image(self):
        self.assertEqual(self.read(), dict(total_spans=4, selected_spans=2, selected_cells=4,
                                          ordinary_static_cells=70, Class_module_loader_cells=90))

    def test_every_linked_counter_required(self):
        for symbol in R.COUNTERS:
            original = self.linked.pop(symbol)
            with self.subTest(symbol=symbol), self.assertRaisesRegex(ValueError, symbol):
                self.read()
            self.linked[symbol] = original + 1
            with self.subTest(symbol=symbol), self.assertRaisesRegex(ValueError, symbol):
                self.read()
            self.linked[symbol] = original

    def test_totals_do_not_mask_wrong_snapshot_or_duplicate_provider(self):
        entry = self.entry
        for old, new in [('lea rax,first', 'lea rax,second'),
                         ('OFFSET second,3', 'OFFSET first,3'),
                         ('[rsp+104],3', '[rsp+104],1'),
                         ('[rsp+80]', '[rsp+96]'),
                         ('[boom_java_class_root_count]', '[boom_probe_static_root_count]'),
                         ('mov edx,4', 'mov edx,3'),
                         ('add rsp,120', 'add rsp,136'),
                         ('.allocstack 120', '.allocstack 136'),
                         ('[rsp+104],3', '[rsp+104],3\n mov QWORD PTR [rsp+96],rax')]:
            self.entry = entry.replace(old, new)
            with self.subTest(change=old), self.assertRaises(ValueError):
                self.read()

    def test_counter_and_directory_must_be_unique(self):
        self.entry += 'boom_selected_provider_root_span_count QWORD 2\n'
        with self.assertRaisesRegex(ValueError, 'ambiguous'):
            self.read()


if __name__ == '__main__':
    unittest.main()
