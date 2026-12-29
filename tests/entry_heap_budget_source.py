"""Exercise development-entry heap specialization and its independent receipt."""
import importlib.util
from pathlib import Path
import struct
from types import SimpleNamespace
import unittest


root = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('entry_heap_budget', root / 'scripts/entry-heap-budget-source.py')
M = importlib.util.module_from_spec(spec)
spec.loader.exec_module(M)
BUDGET = 512 << 20


class HeapProfile(unittest.TestCase):
    def setUp(self):
        raw = (root / 'native/entry/vm_process.asm.inc').read_text(encoding='utf8')
        self.source = raw.replace('vpe_report:\n', M.DIRECTORY + M.FAILURE_CHECK)
        self.capacity = (BUDGET - 128) // 5 * 4 & ~15
        self.counters = [0x50454842, 1, 112, BUDGET, self.capacity, 2048, 32, 4096, 0, 0,
                         3, 18, 17, 0, 1, 1, 0, 0, 170, 70, 170, 0]

    def test_real_entry_retains_main_and_owner_checks(self):
        projected = M.project(self.source, BUDGET)
        self.assertEqual(projected.count(' call boom_vm_call_game_main\n'), 1)
        self.assertIn(' mov ecx,536870912\n call boom_heap_create\n', projected)
        self.assertIn(M.DIRECTORY + M.WRITE + M.FAILURE_CHECK, projected)
        self.assertIn(' mov eax,DWORD PTR [boom_entry_heap_status+104]\n', projected)
        with self.assertRaises(ValueError):
            M.project(projected, BUDGET)

    def test_misaligned_or_out_of_range(self):
        for budget in (True, 3.5, 0, 4095, 4097, (1 << 30) + 4096):
            with self.subTest(budget=budget), self.assertRaises(ValueError):
                M.project(self.source, budget)

    def test_stale_or_ambiguous_entry(self):
        for text in (self.source + M.HEAP_CALL, self.source.replace(M.HEAP_STATS, ''),
                     self.source.replace(' call boom_vm_call_game_main\n', ''),
                     self.source.replace('134217728', '67108864'),
                     self.source.replace(M.DIRECTORY, 'vpe_report:\n')):
            with self.subTest(text=len(text)), self.assertRaises(ValueError):
                M.project(text, BUDGET)

    def test_resize_preserves_later_assembly_additions(self):
        source = M.project(self.source, BUDGET)
        source = source.replace(M.DIRECTORY, 'vpe_report:\n call extra_cleanup\n' + M.DIRECTORY.split('\n', 1)[1])
        source += 'other_value DWORD 536870912\n'
        resized = M.resize(source, BUDGET, 1 << 30)
        self.assertIn(' mov ecx,1073741824\n call boom_heap_create\n', resized)
        self.assertIn('112,1073741824\n', resized)
        self.assertIn('other_value DWORD 536870912\n', resized)
        self.assertEqual(M.resize(resized, 1 << 30, BUDGET), source)

    def test_resize_rejects_stale_creation_or_report(self):
        source = M.project(self.source, BUDGET)
        for stale in (source.replace('112,536870912', '112,4096'),
                      source.replace('ecx,536870912', 'ecx,4096'),
                      source + M.HEAP_CALL, source.replace(M.SNAPSHOT, ''),
                      source.replace(M.WRITE, ''), source + 'boom_entry_heap_status DWORD 0\n'):
            with self.assertRaises(ValueError):
                M.resize(stale, BUDGET, 1 << 30)

    def test_resize_requires_valid_budgets_and_original_main(self):
        source = M.project(self.source, BUDGET)
        for invalid in (True, -4096, 4097, (1 << 30) + 4096):
            self.assertRaises(ValueError, M.resize, source, BUDGET, invalid)
            self.assertRaises(ValueError, M.resize, source, invalid, BUDGET)
        self.assertRaises(ValueError, M.resize, source.replace(' call boom_vm_call_game_main\n', ''),
                          BUDGET, 1 << 30)

    def test_independent_exit_status(self):
        result = M.decode(struct.pack('<4I6Q12I', *self.counters), BUDGET)
        self.assertEqual(result['directory_report_status'], 170)
        self.assertEqual(result['exit_before_reports'], 70)
        self.assertEqual(result['native_error'], 170)
        self.assertEqual(result['Main'], [1, 1, 0])
        self.assertEqual(result['remaining'], self.capacity - 2048)

    def test_offset_worklist_fits_every_minimum_block(self):
        for budget in [4096 * n for n in range(1, 19)] + [1 << 30]:
            with self.subTest(budget=budget):
                capacity = ((budget - 128) // 9 * 8) & ~15
                slots = (budget - 128 - capacity) // 8 * 2
                self.assertGreaterEqual(slots, capacity // 32)
                row = self.counters.copy()
                row[3:8] = [budget, capacity, capacity, capacity // 32, capacity]
                result = M.decode(struct.pack('<4I6Q12I', *row), budget)
                self.assertEqual(result['remaining'], 0)
                self.assertGreater(result['capacity'], (budget - 128) // 5 * 4)

    def test_offset_worklist_rejects_shifted_boundary_and_overflow(self):
        capacity = ((BUDGET - 128) // 9 * 8) & ~15
        for boundary, used in [(capacity - 16, 0), (capacity + 16, 0), (capacity, capacity + 16)]:
            row = self.counters.copy()
            row[4:8] = [boundary, used, 0, used]
            with self.subTest(boundary=boundary, used=used), self.assertRaises(ValueError):
                M.decode(struct.pack('<4I6Q12I', *row), BUDGET)

    def test_in_block_mark_stack_uses_full_payload(self):
        row = self.counters.copy()
        capacity = BUDGET - 128
        row[4:8] = [capacity, capacity, capacity // 32, capacity]
        receipt = M.decode(struct.pack('<4I6Q12I', *row), BUDGET)
        self.assertEqual(receipt['capacity'], capacity)
        self.assertEqual(receipt['remaining'], 0)

    def test_invalid_receipts(self):
        for index, value in [(0, 0), (1, 2), (2, 108), (3, BUDGET // 2), (4, self.capacity - 1),
                             (5, 4200), (6, 65), (7, self.capacity + 1), (-1, 1)]:
            row = self.counters.copy()
            row[index] = value
            with self.subTest(index=index), self.assertRaises(ValueError):
                M.decode(struct.pack('<4I6Q12I', *row), BUDGET)
        with self.assertRaises(ValueError):
            M.decode(bytes(111), BUDGET)

    def test_linked_immediate_and_status(self):
        data = bytearray(256)
        symbols = dict(boom_entry_heap_budget=16, boom_entry_heap_status=64)
        image = SimpleNamespace(at=lambda start, size: data[start:start + size])
        struct.pack_into('<BIB', data, 16, 0xb9, BUDGET, 0xe8)
        struct.pack_into('<4I', data, 64, 0x50454842, 1, 112, BUDGET)
        self.assertEqual(M.verify_linked(image, symbols, BUDGET)['budget'], BUDGET)
        for at in [*range(16, 22), *range(64, 176)]:
            data[at] ^= 1
            with self.subTest(at=at), self.assertRaises(ValueError):
                M.verify_linked(image, symbols, BUDGET)
            data[at] ^= 1


if __name__ == '__main__':
    unittest.main()
