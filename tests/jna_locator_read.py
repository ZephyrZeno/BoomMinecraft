"""Regression tests for IWbemLocator reads through the original JNA pointer service."""
from copy import deepcopy
import importlib.util
from pathlib import Path
import struct
import unittest


spec = importlib.util.spec_from_file_location(
    'jna_locator_read', Path(__file__).resolve().parents[1] / 'scripts/jna-locator-read.py')
R = importlib.util.module_from_spec(spec)
spec.loader.exec_module(R)


def op(pc, opcode, **operand):
    return dict(pc=pc, opcode=opcode, operand=operand)


class LocatorRead(unittest.TestCase):
    def setUp(self):
        self.invoke = dict(selected=True, UID=30, descriptor=R.INVOKE, name='_invokeNativeObject', original_ops=[
            op(0, 42), op(1, 182, Method=dict(owner=R.INVOKER, name='getPointer',
                descriptor='()Lcom/sun/jna/Pointer;', interface=False)), op(4, 9), op(5, 182, Method=R.READ),
            op(8, 58, Local=4), op(10, 25, Local=4), op(12, 27, Local=1),
            op(13, 178, Field=dict(owner='com/sun/jna/Native', name='POINTER_SIZE', descriptor='I')),
            op(16, 104), op(17, 133), op(18, 182, Method=R.READ)])
        self.connect = dict(selected=True, UID=40, descriptor=R.CONNECT, name='ConnectServer', original_ops=[
            op(0, 42), op(1, 6), op(2, 16, Immediate=9), op(4, 189, Class='java/lang/Object'),
            op(59, 182, Method=dict(owner=R.L.LOCATOR, name='_invokeNativeObject',
                                    descriptor=R.INVOKE, interface=False))])

    def test_sdk_ordinals(self):
        methods = (b'HRESULT (STDMETHODCALLTYPE *QueryInterface)(); ULONG (STDMETHODCALLTYPE *AddRef)();'
                   b'ULONG (STDMETHODCALLTYPE *Release)(); HRESULT (STDMETHODCALLTYPE *ConnectServer)();')
        header = b'typedef struct IWbemLocatorVtbl { /* metadata */' + methods + b'} IWbemLocatorVtbl;'
        self.assertEqual(R.sdk_slot(header), 3)
        for bad in (header * 2, header.replace(b'AddRef', b'Release'),
                    header.replace(b'*ConnectServer', b'*Connect'), header.replace(b'/*', b'int extra; /*')):
            with self.assertRaises(ValueError):
                R.sdk_slot(bad)

    def test_slot_and_offsets(self):
        self.assertEqual(R.check_sites(self.invoke, self.connect, 3),
                         dict(slot=3, width=8, offset=24, invoke=30, caller=40, reads=[5, 18]))

    def test_reject_wrong_invocation_bytecode(self):
        for index, bad in [(2, op(4, 10)), (5, op(10, 25, Local=2)), (8, op(16, 96)),
                           (10, op(18, 182, Method=dict(R.READ, name='getLong')))]:
            other = deepcopy(self.invoke)
            other['original_ops'][index] = bad
            with self.subTest(index=index), self.assertRaises(ValueError):
                R.check_sites(other, self.connect, 3)

    def test_reject_another_slot_or_argument_count(self):
        for index, bad in [(1, op(1, 5)), (2, op(2, 16, Immediate=8))]:
            other = deepcopy(self.connect)
            other['original_ops'][index] = bad
            with self.assertRaises(ValueError):
                R.check_sites(self.invoke, other, 3)
        with self.assertRaises(ValueError):
            R.check_sites(self.invoke, self.connect, 2)

    def test_only_an_unmapped_span_can_use_com(self):
        shared = R.L.KERNEL.read_text('utf8') + '\n call jwl_release_all\nEND\n'
        reader = 'option casemap:none\n' + R.P.KERNEL.read_text('utf8') + 'END\n'
        entry = (' lea rcx,jws_report_name\n lea rdx,boom_jna_wide_store_report\n mov r8d,48\n'
                 ' call WriteFile\n cmp eax,48\n call CloseHandle\n lea rcx,jbp_report_name\nEND\n')
        binding = dict(verified=True, observed_processes=2, contract=R.check_sites(self.invoke, self.connect, 3))
        module, load, report = R.project(shared, reader, entry, binding)
        self.assertIn(' cmp eax,1\n jne jpl_unavailable_path\n cmp DWORD PTR [rsp+108],1\n'
                      ' jne jpl_unavailable_path\n mov rcx,[rsp+40]\n call ' + R.SERVICE, load)
        self.assertEqual(load.count(' call ' + R.SERVICE + '\n'), 1)
        self.assertIn(' cmp eax,jco_owner', module)
        self.assertNotIn('[rbx]', R.KERNEL.read_text('utf8'))
        self.assertEqual(report.count(' call WriteFile\n'), 2)
        with self.assertRaises(ValueError):
            R.project(module, load, report, binding)

    def test_post_shutdown_report(self):
        counts = [0x524c4e4a, 1, 48, 3, 4, 1, 1, 2, 0, 1, 0, 1]
        self.assertEqual(R.decode(struct.pack('<12I', *counts))['methods'], 1)
        for index in range(12):
            bad = counts[:]
            bad[index] += 1
            with self.subTest(index=index), self.assertRaises(ValueError):
                R.decode(struct.pack('<12I', *bad))
