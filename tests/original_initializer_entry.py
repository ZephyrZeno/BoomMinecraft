"""Exercise the pre-main entry and distinguish a missing class state from the surviving Java frame."""
import importlib.util
from pathlib import Path
import struct
import unittest
from unittest.mock import patch


spec = importlib.util.spec_from_file_location(
    'initializer_entry', Path(__file__).resolve().parents[1] / 'scripts/original-initializer-entry.py')
M = importlib.util.module_from_spec(spec)
spec.loader.exec_module(M)


class Image:
    base = 0x140000000

    def __init__(self):
        self.data = bytearray(2048)
        self.row_flags = 0x40000000
        struct.pack_into('<4IQ2I', self.data, 64, 0x44535450, 1, 0, 2, self.base + 256, 48, 32)
        struct.pack_into('<6I', self.data, 304, 2, 5, 91, 0, 0, 0)
        struct.pack_into('<3si3siBi', self.data, 768, b'\x48\x8d\x15', 304 - 775,
                         b'\x4c\x8d\x05', 64 - 782, 0xe9, 512 - 787)

    def at(self, rva, size):
        return bytes(self.data[rva:rva + size])

    def virtual_section(self, rva, size):
        return dict(flags=0x60000000 if rva >= 512 else self.row_flags)


class InitializerEntry(unittest.TestCase):
    def setUp(self):
        self.image = Image()
        self.symbols = {M.ROWS: 256, M.POOL: 64, M.STOP: 512, 'boom_batch_initialize_91': 768}
        self.assembly = ('boom_diagnostic_row2 DWORD 2,5,91,0,0,0\n QWORD 0,0,0\n'
                         'PUBLIC boom_batch_initialize_91\nboom_batch_initialize_91 PROC\n'
                         ' lea rdx,boom_diagnostic_row2\n lea r8,boom_diagnostic_pool\n'
                         ' jmp boom_diagnostic_stop_context\nboom_batch_initialize_91 ENDP\n')
        self.owner = dict(role='remaining-original-diagnostics', object='unit', assembly='source')
        self.build = dict(verified=True, objects=['unit'])
        self.report = bytearray(576)
        self.write(0, 0x52454d56, 14)
        for index in (76, 272, 276, 280, 512, 516, 556):
            self.write(index, 1)
        self.write(288, 1, 2)
        self.write(520, 2, 4)
        for index in (12, 296, 560):
            self.write(index, 0xb001, 17, 42, 0)
        self.write(28, 2, 2)
        self.write(80, 86)
        self.write(312, 2)
        self.obs = dict(verified=True, actual_build='build', actual_PE='pe', execution='run',
                        original_Context=dict(kind=0xb001, PC=17, UID=42, depth=0),
                        heap=dict(Main=[0, 0, 0], kind=0xb001, PC=17, UID=42, diagnostic=2,
                                  cleanup=0, native_error=0, exit_before_reports=86),
                        System_stages=[1, 1, 1], Main_stages=[0, 0, 0], main_called=False, main_returned=False,
                        process_exit=86, first_diagnostic_row=2, main_source_row=2, context_row_drops=0,
                        natural_termination=True, timed_out=False)

    def write(self, offset, *values):
        struct.pack_into('<' + 'I' * len(values), self.report, offset, *values)

    def resolve(self):
        return M.resolve(self.report, self.obs, 'obs', self.build, self.owner, self.assembly,
                         self.image, self.symbols)

    def test_target_is_the_class_not_the_outer_method(self):
        stop = self.resolve()
        self.assertEqual(stop['target_class'], 91)
        self.assertEqual(stop['diagnostic']['row_RVA'], 304)
        self.assertEqual(stop['original_Context']['UID'], 42)
        self.assertTrue(stop['before_main'])
        self.assertFalse(stop['execution_inferred'] or stop['next_is_original_Java_Code_gap'])

    def test_main_already_called(self):
        self.write(544, 1, 1, 0)
        self.obs['heap']['Main'] = self.obs['Main_stages'] = [1, 1, 0]
        self.obs['main_called'] = True
        self.assertFalse(self.resolve()['before_main'])

    def test_disagreeing_report_rows(self):
        self.write(312, 1)
        self.assertRaises(ValueError, self.resolve)

    def test_dropped_diagnostic(self):
        self.write(316, 1)
        self.assertRaises(ValueError, self.resolve)

    def test_timed_out(self):
        self.obs['timed_out'] = True
        self.assertRaises(ValueError, self.resolve)

    def test_outer_frame_changed(self):
        self.obs['original_Context']['UID'] = 91
        self.assertRaises(ValueError, self.resolve)

    def test_pool_dimensions_and_base(self):
        for off in (64, 68, 72, 76, 80, 88, 92):
            with self.subTest(offset=off):
                self.image.data[off] ^= 2
                self.assertRaises(ValueError, self.resolve)
                self.image.data[off] ^= 2

    def test_not_a_class_stop(self):
        self.image.data[308] = 3
        self.assertRaises(ValueError, self.resolve)

    def test_wrong_slot(self):
        self.image.data[304] = 1
        self.assertRaises(ValueError, self.resolve)

    def test_mutable_table(self):
        self.image.row_flags |= 0x80000000
        self.assertRaises(ValueError, self.resolve)

    def test_relocated_operands_and_opcodes(self):
        for off in (768, 771, 775, 778, 782, 783):
            with self.subTest(offset=off):
                self.image.data[off] ^= 1
                self.assertRaises(ValueError, self.resolve)
                self.image.data[off] ^= 1

    def test_ambiguous_assembly(self):
        self.assembly *= 2
        self.assertRaises(ValueError, self.resolve)

    def test_class_changed_before_compilation(self):
        stop = self.resolve()
        stop['target_class'] = 92
        with patch.object(M.INIT, 'requests') as walk:
            self.assertRaises(ValueError, M.prepare, None, None, None, stop)
            walk.assert_not_called()

    def test_original_compiler_receives_rederived_requests(self):
        stop = self.resolve()
        plan = dict(requests=[dict(method_id=193)])
        with patch.object(M.INIT, 'requests', return_value=plan) as walk, \
                patch.object(M.REPLAY, '_compile_rows', return_value={'candidate': 'candidate'}) as emit:
            result = M.compile_batch('inputs', 'selection', 'states', stop, compiler='cc', lock='lock',
                                     jdk='jdk', ir='ir', work='work', classes='classes', read_class='reader')
        walk.assert_called_once_with('inputs', 'selection', 'states', 91)
        self.assertEqual(emit.call_args.args[0], plan['requests'])
        self.assertEqual(emit.call_args.kwargs['workers'], 1)
        self.assertEqual(result['initializer_plan'], plan)
        self.assertEqual(result['candidate'], 'candidate')
