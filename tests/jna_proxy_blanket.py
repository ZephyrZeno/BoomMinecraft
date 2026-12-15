"""Check the original WMI policy, real HRESULTs and reference ownership."""
import importlib.util
from pathlib import Path
import struct
import unittest


spec = importlib.util.spec_from_file_location(
    'jna_proxy_blanket', Path(__file__).resolve().parents[1] / 'scripts/jna-proxy-blanket.py')
P = importlib.util.module_from_spec(spec)
spec.loader.exec_module(P)


class ProxyBlanket(unittest.TestCase):
    def setUp(self):
        self.com = dict(initialized=1, closed=1, owner=52, drain_thread=52)
        self.services = dict(created=1, thread=52)
        self.data = [0x42504e4a, 1, 80, 1, 1, 1, 0, 0, 52, 0, 10, 0, 3, 3, 0, 0, 1, 1, 0, 1]
        self.members = {
            21: dict(owner=P.WBEM + 'Locator', name='ConnectServer', interface=False,
                     descriptor='(Ljava/lang/String;)L' + P.WBEM + 'Services;'),
            22: dict(owner=P.WBEM + 'Locator', name='Release', descriptor='()I', interface=False),
            23: dict(owner=P.B.C.OLE, name='INSTANCE', descriptor='L' + P.B.C.OLE + ';'),
            25: P.MEMBER.copy(),
        }
        self.ops = [dict(pc=p, opcode=op, operand=None) for p, op in zip(
            [26, 29, 30, 31, 34, 35, 38, 39, 41, 42, 43, 44, 45, 46, 47],
            [182, 77, 43, 182, 87, 178, 44, 16, 3, 1, 6, 6, 1, 3, 185], strict=True)]
        for i, cp in [(0, 21), (3, 22), (5, 23)]:
            self.ops[i]['operand'] = dict(Constant=cp)
        for i in [1, 6]:
            self.ops[i]['operand'] = dict(Local=2)
        self.ops[7]['operand'] = dict(Immediate=10)
        self.ops[-1].update(operand=dict(Interface=dict(constant=25, count=9)), next=52)

    def member(self, cp):
        return self.members[cp]

    def read(self):
        return P.decode(struct.pack('<20I', *self.data), self.com, self.services)

    def test_original_policy(self):
        self.assertEqual(P.arguments(iter(self.ops), self)['policy'], [10, 0, None, 3, 3, None, 0])

    def test_wrong_service_local(self):
        self.ops[6]['operand'] = dict(Local=1)
        with self.assertRaises(ValueError):
            P.arguments(self.ops, self)

    def test_nonnull_optional_argument(self):
        self.ops[12]['opcode'] = 44
        with self.assertRaises(ValueError):
            P.arguments(self.ops, self)

    def test_wrong_call_descriptor(self):
        self.members[25]['descriptor'] = '()I'
        with self.assertRaises(ValueError):
            P.arguments(self.ops, self)

    def test_original_request(self):
        self.assertEqual(self.read()['completed'], 1)

    def test_failed_hresult_is_a_completed_call(self):
        self.data[9] = 0x80004005
        self.data[15] = 1
        self.assertEqual(self.read()['hresult'], 0x80004005)

    def test_rejection_before_com(self):
        self.data[5:] = [0] * 15
        self.data[7], self.data[18] = 1, 2
        self.assertEqual(self.read()['unsupported'], 1)

    def test_inactive_report(self):
        self.data[4:] = [0] * 16
        self.assertEqual(self.read()['completed'], 0)

    def test_wrong_thread(self):
        self.services['thread'] += 1
        with self.assertRaises(ValueError):
            self.read()

    def test_unbalanced_or_unverified_call(self):
        for i in [0, 2, 4, 5, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19]:
            self.data[i] ^= 0x80000000 if i == 9 else 1
            with self.subTest(index=i), self.assertRaises(ValueError):
                self.read()
            self.data[i] ^= 0x80000000 if i == 9 else 1

    def test_no_created_service(self):
        self.services['created'] = 0
        with self.assertRaises(ValueError):
            self.read()

    def test_no_phantom_result(self):
        self.data[4:] = [0] * 16
        self.data[8] = 52
        with self.assertRaises(ValueError):
            self.read()


if __name__ == '__main__':
    unittest.main()
