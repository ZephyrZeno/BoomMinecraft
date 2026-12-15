"""Reject changes to the primitive reference setter and its receiver path."""
import importlib.util
from pathlib import Path
import unittest


spec = importlib.util.spec_from_file_location(
    'jna_scalar_setter_linked', Path(__file__).resolve().parents[1] / 'scripts/jna-scalar-setter-linked.py')
S = importlib.util.module_from_spec(spec)
spec.loader.exec_module(S)


class ScalarSetter(unittest.TestCase):
    def setUp(self):
        self.name = 'com/sun/jna/ptr/IntByReference'
        self.method = dict(UID=20, name='setValue', descriptor='(I)V', access=1, Code_hex='2ab60004091bb60005b1',
                           emitted_PCs=[0, 1, 4, 5, 6, 9])
        self.calls = [dict(caller=20, opcode=182, PC=1, constant=4,
                           member=dict(owner=self.name, name='getPointer', descriptor='()Lcom/sun/jna/Pointer;',
                                       interface=False)),
                      dict(caller=20, opcode=182, PC=6, constant=5,
                           member=dict(owner='com/sun/jna/Pointer', name='setInt', descriptor='(JI)V',
                                       interface=False))]
        self.table = dict(rows=[dict(receiver=45, target=30, error=0), dict(receiver=46, target=31, error=0)])

    def check_shape(self):
        return S.shape(self.name, self.method, self.calls)

    def test_setter(self):
        self.assertEqual(self.check_shape(), 'Int')

    def test_long_operand(self):
        self.name = 'com/sun/jna/ptr/LongByReference'
        self.method.update(descriptor='(J)V', Code_hex='2ab60004091fb60005b1')
        self.calls[0]['member']['owner'] = self.name
        self.calls[1]['member'].update(name='setLong', descriptor='(JJ)V')
        self.assertEqual(self.check_shape(), 'Long')

    def test_other_owner(self):
        self.name = 'example/IntByReference'
        with self.assertRaises(ValueError):
            self.check_shape()

    def test_ignored_offset(self):
        self.method['Code_hex'] = '2ab600040a1bb60005b1'
        with self.assertRaises(ValueError):
            self.check_shape()

    def test_changed_pool_entry(self):
        self.calls[0]['constant'] += 1
        with self.assertRaises(ValueError):
            self.check_shape()

    def test_wrong_width(self):
        self.calls[1]['member']['descriptor'] = '(JJ)V'
        with self.assertRaises(ValueError):
            self.check_shape()

    def test_wrong_invocation(self):
        self.calls[1]['opcode'] = 183
        with self.assertRaises(ValueError):
            self.check_shape()

    def test_incomplete_trace(self):
        self.method['emitted_PCs'].remove(5)
        with self.assertRaises(ValueError):
            self.check_shape()

    def test_distinct_destinations(self):
        self.assertEqual([S.target(self.table, i) for i in [45, 46]], [30, 31])

    def test_unmatched_receiver(self):
        with self.assertRaises(ValueError):
            S.target(self.table, 47)

    def test_duplicate_receiver(self):
        self.table['rows'][0]['receiver'] = 46
        with self.assertRaises(ValueError):
            S.target(self.table, 46)

    def test_error_row(self):
        self.table['rows'][1]['error'] = 1
        with self.assertRaises(ValueError):
            S.target(self.table, 46)


if __name__ == '__main__':
    unittest.main()
