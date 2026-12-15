"""Class initialization failure report and linked descriptor tests."""
import importlib.util
from pathlib import Path
import struct
import unittest


spec = importlib.util.spec_from_file_location(
    'class_failure_report', Path(__file__).resolve().parents[1] / 'scripts/class-failure-report.py')
F = importlib.util.module_from_spec(spec)
spec.loader.exec_module(F)


class ClassReport(unittest.TestCase):
    def setUp(self):
        self.ids = {'22': 80, '3': 144, '5': 208, '11': 272}
        self.header = [F.MAGIC, 1, 4, 1, 0, 1, 2, 0]
        self.rows = [[3, 20, 212, 510, 3], [22, 20, 8, 654, 9]]

    def pack(self):
        return struct.pack('<8I', *self.header) + b''.join(struct.pack('<5I', *r) for r in self.rows)

    def decode(self):
        return F.decode(self.pack(), self.ids)

    def test_nested_failures(self):
        self.assertEqual(F.directory(self.ids), [3, 5, 11, 22])
        self.assertEqual(self.decode()['rows'][1], dict(class_id=22, kind=20, UID=654, PC=8, depth=9))

    def test_no_failures(self):
        self.header[3:7] = [2, 1, 1, 0]
        self.rows.clear()
        self.assertEqual(self.decode()['rows'], [])

    def test_header(self):
        for i in range(8):
            self.header[i] ^= 1
            with self.subTest(i=i), self.assertRaises(ValueError):
                self.decode()
            self.header[i] ^= 1

    def test_truncation(self):
        data = self.pack()
        for length in range(len(data)):
            with self.subTest(length=length), self.assertRaises(ValueError):
                F.decode(data[:length], self.ids)

    def test_trailer(self):
        with self.assertRaises(ValueError):
            F.decode(self.pack() + bytes(20), self.ids)

    def test_missing_class(self):
        self.rows[0][0] = 4
        with self.assertRaises(ValueError):
            self.decode()

    def test_repeated_class(self):
        self.rows[0][0] = 22
        with self.assertRaises(ValueError):
            self.decode()

    def test_out_of_order(self):
        self.rows.reverse()
        with self.assertRaises(ValueError):
            self.decode()

    def test_zero_kind(self):
        self.rows[1][1] = 0
        with self.assertRaises(ValueError):
            self.decode()

    def test_bad_directory(self):
        for bad in ({}, {'3': 104, '4': 104}, {'3': 0}, {'-2': 32}, {'3': 5}, {'03': 8},
                    {str(F.LIMIT): 16}, {'5': 1 << 32}, {'x': 16}):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                F.directory(bad)

    def test_generation(self):
        entry = ('EXTERN boom_class5:BYTE\n.code\nboom_process_entry PROC FRAME\n'
                 ' call WriteFile\n lea rcx,jwn_report_name\nvpe_io_failed:\nvpe_close_failed:\n'
                 'boom_process_entry ENDP\nEND\n')
        inventory = dict(verified=True, other=[], candidates=self.ids)
        result = F.project(entry, inventory)
        self.assertEqual(result.count('EXTERN boom_class5:BYTE'), 1)
        self.assertIn(' QWORD OFFSET boom_class3\n QWORD OFFSET boom_class5\n', result)
        self.assertIn('boom_class_failure_report BYTE 112 DUP(?)', result)
        with self.assertRaises(ValueError):
            F.project(result, inventory)

    def test_no_slot_insertion_without_exit(self):
        with self.assertRaises(ValueError):
            F.project('END\n', dict(verified=True, other=[], candidates=self.ids))


class LinkedDescriptors(unittest.TestCase):
    def setUp(self):
        self.base = 0x140000000
        self.table = struct.pack('<2Q', self.base + 256, self.base + 320)
        self.symbols = {F.SLOTS: 32, F.REPORT: 400, F.COLLECT: 880, 'boom_class8': 256, 'boom_class9': 320}
        self.descriptors = {256: 8, 320: 9}
        self.flags = {32: 0x40000000, 256: 0xc0000000, 320: 0xc0000000, 400: 0xc0000000,
                      1000: 0x60000000}

    def virtual_section(self, rva, size):
        return {'flags': self.flags[rva]}

    def at(self, rva, size):
        if rva == 32:
            return self.table
        return struct.pack('<4IQ2I', 0x434c4153, 2, 0, 0, self.base + 1000, self.descriptors[rva], 0)

    def check(self):
        return F.verify_linked(self, self.symbols, {'8': 24, '9': 48}, self.base)

    def test_relocated_addresses(self):
        self.assertEqual(self.check()['count'], 2)

    def test_swapped_slots(self):
        self.table = self.table[8:] + self.table[:8]
        with self.assertRaises(ValueError):
            self.check()

    def test_wrong_class_id(self):
        self.descriptors[256] = 7
        with self.assertRaises(ValueError):
            self.check()

    def test_wrong_section(self):
        for address in self.flags:
            self.flags[address] ^= 0x80000000
            with self.subTest(address=address), self.assertRaises(ValueError):
                self.check()
            self.flags[address] ^= 0x80000000


if __name__ == '__main__':
    unittest.main()
