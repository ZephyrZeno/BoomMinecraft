"""Check both diagnostic scopes against the same ABI 14 execution."""
import importlib.util
from pathlib import Path
import struct
import unittest


path = Path(__file__).resolve().parents[1] / 'scripts' / 'original-entry-stop-routing.py'
spec = importlib.util.spec_from_file_location('original_stop_routing', path)
M = importlib.util.module_from_spec(spec)
spec.loader.exec_module(M)


class StopRouting(unittest.TestCase):
    def setUp(self):
        self.report = bytearray(576)
        struct.pack_into('<9I', self.report, 0, 0x52454D56, 14, 3, 0xb001, 10, 5, 1, 2, 44)
        struct.pack_into('<I', self.report, 312, 78)
        self.obs = dict(verified=True, natural_termination=True, timed_out=False,
                        original_Context=dict(kind=0xb001, PC=10, UID=5, depth=1),
                        first_diagnostic_row=44, actual_PE='image', actual_build='build', execution='one')
        self.sources = {}
        for row, uid, native in [(44, 82, False), (78, 91, True)]:
            target = dict(ClassID=31, UID=uid, already_selected_Code=False, access=256 if native else 1,
                          Code_length=None if native else 6, Code_SHA256=None if native else 'a' * 64)
            diagnostic = dict(row=row, DWORDs=[row, 2 if native else 1, 31, uid, 0, 0],
                              canonical_symbol='boom_m' + str(uid))
            self.sources[row] = dict(verified=True, target=target, diagnostic=diagnostic,
                                     next_is_original_Java_Code_gap=not native, actual_PE='image',
                                     actual_build='build', actual_execution='one',
                                     original_Context=self.obs['original_Context'].copy())

    def plan(self):
        return M.plan(self.report, self.obs, self.sources)

    def test_distinct_stops(self):
        plan = self.plan()
        self.assertTrue(plan['distinct'])
        self.assertEqual([(r['kind'], r['rows']) for r in plan['requests']],
                         [('native', [78]), ('bytecode', [44])])
        self.assertFalse(plan['caller_inferred'])

    def test_single_stop(self):
        struct.pack_into('<I', self.report, 312, 44)
        del self.sources[78]
        request, = self.plan()['requests']
        self.assertEqual(request['rows'], [44])
        self.assertEqual(request['scopes'], ['main', 'first_process'])

    def test_unavailable_rows(self):
        for offset, value in [(4, 13), (12, 20), (28, 1), (32, 0), (312, 0), (316, 1)]:
            with self.subTest(offset=offset):
                data = self.report.copy()
                struct.pack_into('<I', data, offset, value)
                self.assertRaises(ValueError, M.rows, data)
        self.assertRaises(ValueError, M.rows, self.report[:-1])

    def test_cross_run(self):
        self.sources[78]['actual_execution'] = 'two'
        self.assertRaises(ValueError, self.plan)

    def test_wrong_category(self):
        self.sources[78]['diagnostic']['DWORDs'][1] = 1
        self.assertRaises(ValueError, self.plan)

    def test_missing_first(self):
        del self.sources[44]
        self.assertRaises(ValueError, self.plan)

    def test_native_body(self):
        self.sources[78]['target']['Code_length'] = 20
        self.assertRaises(ValueError, self.plan)

    def test_wrong_context(self):
        self.obs['original_Context']['UID'] = 6
        self.assertRaises(ValueError, self.plan)

    def test_progress_rejects_invalid_order_levels_and_game_context(self):
        struct.pack_into('<II', self.report, 76, 1, 86)
        struct.pack_into('<6I', self.report, 272, 1, 1, 1, 0, 1, 2)
        struct.pack_into('<4I', self.report, 512, 1, 1, 2, 4)
        struct.pack_into('<4I', self.report, 544, 1, 1, 0, 1)
        for offset in (296, 560):
            struct.pack_into('<4I', self.report, offset, 0xb001, 10, 5, 0)
        heap = dict(kind=0xb001, PC=10, UID=5, diagnostic=44, Main=[1, 1, 0],
                    cleanup=0, native_error=0, exit_before_reports=86)
        self.assertTrue(M.progress(self.report, heap, 1)['main_called'])
        for offset, value in [(76, 0), (280, 0), (284, 1), (288, 0), (292, 1),
                              (512, 0), (520, 1), (524, 3), (528, 1), (540, 1),
                              (544, 0), (548, 2), (552, 1), (556, 0), (568, 8)]:
            with self.subTest(offset=offset), self.assertRaises(ValueError):
                data = self.report.copy()
                struct.pack_into('<I', data, offset, value)
                M.progress(data, heap, 1)
