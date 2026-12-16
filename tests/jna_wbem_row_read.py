"""Tests for the IWbemClassObject read boundary. No WMI service required."""
import importlib.util
from pathlib import Path
import struct
import unittest


spec = importlib.util.spec_from_file_location(
    'jna_wbem_row_read', Path(__file__).resolve().parents[1] / 'scripts/jna-wbem-row-read.py')
S = importlib.util.module_from_spec(spec)
spec.loader.exec_module(S)


class RowRead(unittest.TestCase):
    def setUp(self):
        self.com = dict(initialized=1, closed=1, owner=42, drain_thread=42)
        self.rows = dict(created=1, published=1, released=1, readbacks=1, live=0, cleanup_errors=0,
                         thread=42, drain_thread=42)
        self.words = [0x52574e4a, 1, 64, 4, 4, 1, 1, 2, 42, 0, 0, 1, 0, 0, 1, 0]

    def read(self):
        return S.decode(struct.pack('<16I', *self.words), self.com, self.rows)

    def test_counters(self):
        r = self.read()
        self.assertEqual((r['tables'], r['get_slots'], r['pending'], r['unmatched']), (1, 1, 1, 1))

    def test_no_hits(self):
        self.words[4:] = [1, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 0]
        self.assertEqual(self.read()['thread'], 0)
        self.words[8] = 42
        with self.assertRaises(ValueError):
            self.read()

    def test_bad_report(self):
        for i in range(len(self.words)):
            with self.subTest(word=i), self.assertRaises(ValueError):
                self.words[i] += 1
                try:
                    self.read()
                finally:
                    self.words[i] -= 1
        with self.assertRaises(ValueError):
            S.decode(bytes(63), self.com, self.rows)

    def test_bad_row_lifetime(self):
        for key in self.rows:
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.rows[key] ^= 1
                try:
                    self.read()
                finally:
                    self.rows[key] ^= 1

    def test_bad_apartment(self):
        for key in self.com:
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.com[key] ^= 1
                try:
                    self.read()
                finally:
                    self.com[key] ^= 1

    @staticmethod
    def table():
        names = ['QueryInterface', 'AddRef', 'Release', 'GetQualifierSet']
        methods = [f"{'ULONG' if i in (1, 2) else 'HRESULT'} (STDMETHODCALLTYPE *{name}) ();"
                   for i, name in enumerate(names)]
        methods.append('HRESULT (STDMETHODCALLTYPE *Get)(IWbemClassObject *This, LPCWSTR wszName, '
                       'long lFlags, VARIANT *pVal, CIMTYPE *pType, long *plFlavor);')
        return ('typedef struct IWbemClassObjectVtbl {\n' + '\n'.join(methods)
                + '\n} IWbemClassObjectVtbl;').encode('ascii')

    def test_sdk(self):
        self.assertEqual(S.sdk_slot(self.table()), 4)
        with self.assertRaises(ValueError):
            S.sdk_slot(self.table() * 2)

    def test_changed_slot_or_abi(self):
        for old, new in [(b'GetQualifierSet', b'Reset'), (b'LPCWSTR', b'BSTR'), (b'VARIANT *', b'VARIANT **'),
                         (b'long lFlags', b'long *lFlags'), (b'CIMTYPE', b'VARTYPE')]:
            with self.subTest(old=old), self.assertRaises(ValueError):
                S.sdk_slot(self.table().replace(old, new))

    def set_sources(self):
        self.proof = dict(verified=True, contract=dict(slot=4, offset=32, reads=[5, 18]), execution_inferred=False)
        self.shared = (' mov rbx,rcx\n cmp jqx_live,0\n je jer_service\n call boom_jna_enumerator_read\n'
                       'jwn_head QWORD 0\nboom_jna_wbem_readback ENDP\nEND\n')
        self.entry = (' lea rcx,jer_report_name\n lea rdx,boom_jna_enumerator_read_report\n'
                      ' mov r8d,64\n call WriteFile\n cmp eax,64\n call CloseHandle\n'
                      ' lea rcx,jqx_report_name\nEND\n')

    def test_keep_fallback(self):
        self.set_sources()
        shared, entry = S.project(self.shared, self.entry, self.proof)
        self.assertIn('jnz jlr_done\n mov rcx,rbx\njwr_enumerator:\n cmp jqx_live,0', shared)
        self.assertLess(shared.index('call ' + S.SERVICE), shared.index('call boom_jna_enumerator_read'))
        self.assertEqual(entry.count(' call WriteFile\n'), 2)
        self.assertEqual(entry.count(' call CloseHandle\n'), 2)
        self.assertEqual(entry.count(' lea rdx,' + S.REPORT + '\n'), 1)
        with self.assertRaises(ValueError):
            S.project(shared, entry, self.proof)

    def test_missing_readback(self):
        self.set_sources()
        with self.assertRaises(ValueError):
            S.project(self.shared.replace('wbem_readback', 'unknown'), self.entry, self.proof)

    def test_changed_report_width(self):
        self.set_sources()
        with self.assertRaises(ValueError):
            S.project(self.shared, self.entry.replace('64', '32'), self.proof)

    def test_disallow_unverified_slot(self):
        self.set_sources()
        self.proof['contract']['offset'] = 40
        with self.assertRaises(ValueError):
            S.project(self.shared, self.entry, self.proof)

    @staticmethod
    def method():
        cp = {4: dict(Class='java/lang/Object'), 10: S._call(S.ROW, 'getPointer', '()L' + S.POINTER + ';'),
              21: S._call('java/lang/Integer', 'valueOf', '(I)Ljava/lang/Integer;'),
              39: dict(Class=S.RESULT), 41: S._call(S.ROW, '_invokeNativeObject', S.INVOKE),
              44: dict(Class=S.RESULT)}
        codes = [42, 7, 16, 189, 89, 3, 42, 182, 83, 89, 4, 43, 83, 89, 5, 28, 184, 83, 89, 6,
                 45, 83, 89, 7, 25, 83, 89, 8, 25, 83, 18, 182, 192, 176]
        pc, ops, symbols = 0, [], []
        for opcode in codes:
            arg = None
            if pc in cp:
                symbols.append(dict(pc=pc, cp=pc, symbol=cp[pc]))
                arg = dict(Constant=pc)
            elif opcode == 25:
                arg = dict(Local=4 if pc == 31 else 5)
            elif opcode == 16:
                arg = dict(Immediate=6)
            ops.append(dict(opcode=opcode, operand=arg, pc=pc))
            pc += 3 if opcode in (182, 184, 189, 192) else 2 if arg else 1
        return dict(uid=11, ops=ops, symbols=symbols, name='Get', descriptor=S.GET)

    def test_property_slot(self):
        self.assertEqual(S.check_get(self.method(), 4), dict(slot=4, offset=32, count=6, caller=11, pc=41))

    def test_output_order(self):
        method = self.method()
        method['ops'][24]['operand'] = dict(Local=5)
        with self.assertRaises(ValueError):
            S.check_get(method, 4)

    def test_wrong_call(self):
        method = self.method()
        method['symbols'][4]['symbol']['Method']['owner'] = S.INVOKER
        with self.assertRaises(ValueError):
            S.check_get(method, 4)

    def test_wrong_arity(self):
        method = self.method()
        method['ops'][2]['operand'] = dict(Immediate=5)
        with self.assertRaises(ValueError):
            S.check_get(method, 4)
