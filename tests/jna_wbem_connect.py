"""Checks for the slot-specific JNA to WMI adapter and its native observations."""
import importlib.util
from pathlib import Path
import struct
import unittest


spec = importlib.util.spec_from_file_location(
    'jna_wbem_connect', Path(__file__).resolve().parents[1] / 'scripts/jna-wbem-connect.py')
W = importlib.util.module_from_spec(spec)
spec.loader.exec_module(W)


class ConnectServer(unittest.TestCase):
    def setUp(self):
        self.apartment = dict(initialized=1, owner=11, closed=1, drain_thread=11)
        self.result = [0x43574e4a, 1, 96, 3, 1, 1, 0, 0, 1, 1, 0, 1, 0, 1, 11, 11, 0, 1, 1, 1, 0, 0, 1, 1]
        self.shape = [0x53574e4a, 1, 96, 3, 1, 105, 0, 0, 1, 9, 1, 1, 0, 0, 0, 3, 0, 0, 2, 1, 1, 0, 8, 1]
        self.edges = [dict(call_RVA=1100, PC=213, label='boom_m34')]

    def test_sdk_signature(self):
        header = b"""typedef struct IWbemLocatorVtbl {
        HRESULT (STDMETHODCALLTYPE *QueryInterface)();
        ULONG (STDMETHODCALLTYPE *AddRef)();
        ULONG (STDMETHODCALLTYPE *Release)();
        HRESULT (STDMETHODCALLTYPE *ConnectServer)(IWbemLocator * This, /*in*/ const BSTR strNetworkResource,
        const BSTR strUser, const BSTR strPassword, const BSTR strLocale, long lSecurityFlags,
        const BSTR strAuthority, IWbemContext *pCtx, IWbemServices **ppNamespace);
        } IWbemLocatorVtbl;"""
        self.assertEqual(W.sdk(header), 3)
        for before, after in ((b'long', b'short'), (b'**', b'*'), (b'strUser', b'strPassword'),
                              (b'IWbemContext', b'IWbemLocator')):
            with self.assertRaises(ValueError):
                W.sdk(header.replace(before, after))

    def test_observation_binds_relative_site(self):
        data = struct.pack('<24I', *self.shape)
        self.assertEqual(W.match_shape(data, self.edges, 1000, 34), 213)
        for edges, base, method in [(self.edges * 2, 1000, 34), (self.edges, 1001, 34), (self.edges, 1000, 35)]:
            with self.assertRaises(ValueError):
                W.match_shape(data, edges, base, method)

    def test_observation_rejects_other_arguments(self):
        for i in range(24):
            bad = self.shape.copy()
            bad[i] += 1
            with self.subTest(word=i), self.assertRaises(ValueError):
                W.match_shape(struct.pack('<24I', *bad), self.edges, 1000, 34)

    def test_java_argument_order(self):
        def op(code, **data):
            return dict(opcode=code, operand=data or 'None')

        ops = [None] * 4
        for i, load in enumerate([42, 43, 44, 45, 25, 21, 25, 25, 25]):
            ops.extend([op(89), op(3 + i) if i < 6 else op(16, Immediate=i), op(load, Local=i)])
            if i == 0:
                ops.append(op(182, Method=dict(owner=W.L.LOCATOR, name='getPointer', interface=False,
                                               descriptor='()Lcom/sun/jna/Pointer;')))
            if i == 5:
                ops.append(op(184, Method=dict(owner=W.L.INTEGER, name='valueOf', interface=False,
                                               descriptor='(I)Ljava/lang/Integer;')))
            ops.append(op(83))
        result = W.L.WIN + 'WinNT$HRESULT'
        ops.extend([op(18, Class=result), op(182), op(192, Class=result), op(176)])
        W.arguments(ops)
        for i, value in enumerate(ops):
            if value and ('Local' in value['operand'] or value['opcode'] in (83, 184, 192)):
                with self.subTest(index=i), self.assertRaises(ValueError):
                    W.arguments(ops[:i] + [op(25, Local=99)] + ops[i+1:])

    def test_success_and_early_exit(self):
        success = W.decode(struct.pack('<24I', *self.result), self.apartment)
        self.assertEqual(success['published'], success['released'])
        idle = W.decode(struct.pack('<24I', *self.result[:4], *([0] * 20)), {})
        self.assertEqual(idle['requests'], 0)

    def test_windows_error_is_returned(self):
        fail = self.result.copy()
        for i in [9, 11, 13, 15, 17]:
            fail[i] = 0
        fail[10], fail[16] = 1, 0x8004100E
        record = W.decode(struct.pack('<24I', *fail), self.apartment)
        self.assertEqual((record['completed'], record['failed'], record['unsupported']), (1, 1, 0))

    def test_unbalanced_or_foreign_owner(self):
        for i in range(24):
            bad = self.result.copy()
            bad[i] = 0x8004100E if i == 16 else bad[i] + 1
            with self.subTest(word=i), self.assertRaises(ValueError):
                W.decode(struct.pack('<24I', *bad), self.apartment)
        with self.assertRaises(ValueError):
            W.decode(struct.pack('<24I', *self.result), dict(self.apartment, owner=12))
