"""Verify local OSHI query qualification and COM resource accounting."""
import importlib.util
from pathlib import Path
import struct
import unittest


spec = importlib.util.spec_from_file_location(
    'jna_wbem_query', Path(__file__).resolve().parents[1] / 'scripts/jna-wbem-query.py')
Q = importlib.util.module_from_spec(spec)
spec.loader.exec_module(Q)


class WbemQuery(unittest.TestCase):
    def setUp(self):
        self.com = dict(initialized=1, closed=1, owner=23, drain_thread=23)
        self.connection = dict(created=1, thread=23)
        self.words = [0x58514e4a, 1, 112, 20, 1, 1, 0, 0, 1, 1, 0, 1, 0, 1, 23, 23,
                      0, 1, 1, 1, 0, 0, 1, 1, 1, 1, 48, 0]
        prop = dict(Class=Q.DRIVER + '$ProcessorIdProperty')
        self.first = {0: dict(Class=Q.QUERY), 4: self.literal('Win32_Processor'), 6: prop,
                      22: dict(Method=dict(name='queryWMI'))}
        self.property = {0: prop, 4: self.literal('PROCESSORID')}
        self.builder = {15: self.literal('SELECT '), 66: self.literal(' FROM '), 80: self.literal('WQL')}

    @staticmethod
    def literal(s):
        return dict(StringUtf16=list(map(ord, s)))

    def read(self):
        return Q.decode(struct.pack('<28I', *self.words), self.com, self.connection)

    def test_original_policy(self):
        self.assertEqual(Q.policy(self.first, self.property, self.builder),
                         ('WQL', 'SELECT PROCESSORID FROM Win32_Processor'))

    def test_other_class(self):
        self.first[4] = self.literal('Other')
        with self.assertRaises(ValueError):
            Q.policy(self.first, self.property, self.builder)

    def test_different_column(self):
        self.property[4] = self.literal('*')
        with self.assertRaises(ValueError):
            Q.policy(self.first, self.property, self.builder)

    def test_embedded_nul(self):
        self.builder[80] = self.literal('WQL\x00')
        with self.assertRaises(ValueError):
            Q.policy(self.first, self.property, self.builder)

    def test_success(self):
        r = self.read()
        self.assertEqual((r['created'], r['released'], r['hresult']), (1, 1, 0))

    def test_unused_report(self):
        self.words[4:] = [0] * 24
        self.assertEqual(self.read()['calls'], 0)

    def test_failed_hresult(self):
        self.words[9:14] = [0, 1, 0, 0, 0]
        self.words[15:18] = [0, 0x8004100e, 0]
        self.assertEqual(self.read()['hresult'], 0x8004100e)

    def test_busy_before_query(self):
        self.words[5:] = [0] * 23
        self.words[7], self.words[27] = 1, 7
        self.assertEqual(self.read()['unsupported'], 1)

    def test_report_corruption(self):
        for i in range(28):
            mask = 0x80000000 if i == 16 else 1
            self.words[i] ^= mask
            with self.subTest(index=i), self.assertRaises(ValueError):
                self.read()
            self.words[i] ^= mask

    def test_owner_mismatch(self):
        self.connection['thread'] += 1
        with self.assertRaises(ValueError):
            self.read()

    def test_no_connection(self):
        self.connection['created'] = 0
        with self.assertRaises(ValueError):
            self.read()

    def test_truncated_report(self):
        with self.assertRaises(ValueError):
            Q.decode(bytes(108), self.com, self.connection)


if __name__ == '__main__':
    unittest.main()
