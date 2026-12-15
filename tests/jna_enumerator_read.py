"""Coverage for enumerator slot checks and the native read report."""
import importlib.util
from pathlib import Path
import struct
import unittest


spec = importlib.util.spec_from_file_location(
    'jna_enumerator_read', Path(__file__).resolve().parents[1] / 'scripts/jna-enumerator-read.py')
S = importlib.util.module_from_spec(spec)
spec.loader.exec_module(S)


class EnumeratorRead(unittest.TestCase):
    def setUp(self):
        self.com = dict(initialized=1, closed=1, owner=42, drain_thread=42)
        self.query = dict(created=1, published=1, released=1, live=0, thread=42, drain_thread=42)
        self.words = [0x52454e4a, 1, 64, 4, 4, 1, 1, 2, 42, 0, 0, 2, 0, 0, 0, 0]

    def read(self):
        return S.decode(struct.pack('<16I', *self.words), self.com, self.query)

    @staticmethod
    def table():
        names = ['QueryInterface', 'AddRef', 'Release', 'Reset', 'Next']
        declarations = [f"{'ULONG' if i in (1, 2) else 'HRESULT'} (STDMETHODCALLTYPE *{name}) ();"
                        for i, name in enumerate(names)]
        declarations[-1] = ('HRESULT (STDMETHODCALLTYPE *Next) (__RPC__in IEnumWbemClassObject *This, '
                            'long lTimeout, ULONG uCount, __RPC__out_ecount_part(uCount, *puReturned) '
                            'IWbemClassObject **apObjects, __RPC__out ULONG *puReturned);')
        return ('typedef struct IEnumWbemClassObjectVtbl { /* annotation; */ ' +
                ' '.join(declarations) + '} IEnumWbemClassObjectVtbl;').encode()

    def test_sdk_slot(self):
        self.assertEqual(S.sdk_slot(self.table()), 4)

    def test_slot_shift(self):
        extra = b'HRESULT (STDMETHODCALLTYPE *Another) (); '
        needle = b'HRESULT (STDMETHODCALLTYPE *Next'
        with self.assertRaises(ValueError):
            S.sdk_slot(self.table().replace(needle, extra + needle))

    def test_wrong_output_width(self):
        with self.assertRaises(ValueError):
            S.sdk_slot(self.table().replace(b'ULONG *puReturned', b'ULONG64 *puReturned'))

    def test_wrong_output_type(self):
        with self.assertRaises(ValueError):
            S.sdk_slot(self.table().replace(b'**apObjects', b'*apObjects'))

    def test_ambiguous_declarations(self):
        with self.assertRaises(ValueError):
            S.sdk_slot(self.table() * 2)

    def test_wrong_inherited_slot(self):
        with self.assertRaises(ValueError):
            S.sdk_slot(self.table().replace(b'Release', b'Other'))

    @staticmethod
    def method():
        def call(owner, name, descriptor):
            return dict(Method=dict(owner=owner, name=name, descriptor=descriptor, interface=False))

        box = call('java/lang/Integer', 'valueOf', '(I)Ljava/lang/Integer;')
        pointer = call(S.Q.ENUMERATOR, 'getPointer', '()Lcom/sun/jna/Pointer;')
        invoke = call(S.Q.ENUMERATOR, '_invokeNativeObject', S.Q.R.R.INVOKE)
        symbols = [
            dict(pc=pc, cp=key, symbol=ref) for pc, key, ref in [
                (3, 9, dict(Class='java/lang/Object')), (9, 10, pointer), (16, 11, box), (23, 11, box),
                (36, 12, dict(Class=S.RESULT)), (38, 13, invoke), (41, 12, dict(Class=S.RESULT))]]
        ops = []
        pc = 0
        for op in [42, 7, 8, 189, 89, 3, 42, 182, 83, 89, 4, 27, 184, 83, 89, 5, 28, 184, 83,
                   89, 6, 45, 83, 89, 7, 25, 83, 18, 182, 192, 176]:
            operand = next((dict(Constant=s['cp']) for s in symbols if s['pc'] == pc), None)
            ops.append(dict(pc=pc, opcode=op, operand=dict(Local=4) if op == 25 else operand))
            pc += 3 if op in (182, 184, 189, 192) else 2 if op in (25, 18) else 1
        return dict(name='Next', descriptor=S.NEXT, uid=17, ops=ops, symbols=symbols)

    def test_original_argument_array(self):
        self.assertEqual(S.check_next(self.method(), 4), dict(slot=4, offset=32, count=5, caller=17, pc=38))

    def test_wrong_slot_constant(self):
        method = self.method()
        method['ops'][1]['opcode'] = 6
        with self.assertRaises(ValueError):
            S.check_next(method, 4)

    def test_swapped_count_and_timeout(self):
        method = self.method()
        method['ops'][11]['opcode'], method['ops'][16]['opcode'] = 28, 27
        with self.assertRaises(ValueError):
            S.check_next(method, 4)

    def test_wrong_count_pointer(self):
        method = self.method()
        method['ops'][25]['operand'] = dict(Local=3)
        with self.assertRaises(ValueError):
            S.check_next(method, 4)

    def test_wrong_invocation_constant(self):
        method = self.method()
        method['symbols'][-2]['cp'] += 2
        with self.assertRaises(ValueError):
            S.check_next(method, 4)

    def test_read_after_misses(self):
        report = self.read()
        self.assertEqual((report['tables'], report['next_slots'], report['unmatched']), (1, 1, 2))

    def test_no_reads(self):
        self.words[4:] = [0] * 12
        self.assertEqual(self.read()['requests'], 0)

    def test_closed_thread_rejection(self):
        self.words[4:] = [1, 0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0]
        self.assertEqual(self.read()['inactive'], 1)

    def test_inconsistent_report(self):
        for i in range(16):
            self.words[i] ^= 1
            with self.subTest(index=i), self.assertRaises(ValueError):
                self.read()
            self.words[i] ^= 1

    def test_wrong_owner(self):
        self.query['thread'] += 1
        with self.assertRaises(ValueError):
            self.read()

    def test_no_enumerator(self):
        self.query['created'] = 0
        with self.assertRaises(ValueError):
            self.read()

    def test_unpublished(self):
        self.query['published'] = 0
        with self.assertRaises(ValueError):
            self.read()

    def test_leaked(self):
        self.query.update(live=1, released=0)
        with self.assertRaises(ValueError):
            self.read()

    def test_wrong_drain_thread(self):
        self.query['drain_thread'] += 1
        with self.assertRaises(ValueError):
            self.read()

    def test_no_apartment(self):
        self.com['initialized'] = 0
        with self.assertRaises(ValueError):
            self.read()

    def test_no_spurious_owner(self):
        self.words[4:] = [0] * 12
        self.words[8] = 42
        with self.assertRaises(ValueError):
            self.read()


if __name__ == '__main__':
    unittest.main()
