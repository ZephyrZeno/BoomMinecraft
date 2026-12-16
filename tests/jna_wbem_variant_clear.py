"""WMI VARIANT ownership, Win64 call selection and cleanup records."""
import importlib.util
from pathlib import Path
import struct
import sys
import unittest
from unittest.mock import patch


def load(name):
    path = Path(__file__).resolve().parents[1] / 'scripts' / (name + '.py')
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


C = load('jna-wbem-variant-clear')
P = load('jna-wbem-property')
B = C.B


class ExplicitClear(unittest.TestCase):
    def setUp(self):
        self.com = dict(initialized=1, closed=1, owner=31, drain_thread=31)
        self.rows = dict(readbacks=1, thread=31, drain_thread=31)
        self.reader = dict(get_slots=1, thread=31)
        self.words = [0x43564e4a, 1, 96, 24, 1, 1, 0, 0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 31, 0, 0, 0]
        self.prop = [0x47574e4a, 1, 128, 4, 1, 1, 0, 0, 1, 1, 0, 1, 0, 1, 31, 0,
                     0, 1, 3, 3, 0, 0, 1, 1, 1, 1, 1, 0, 8, 8, 0, 0]

    def read(self):
        return C.decode(struct.pack('<24I', *self.words), self.com)

    def result(self, explicit):
        return P.decode(struct.pack('<32I', *self.prop), self.com, self.rows, self.reader, explicit=explicit)

    def test_explicit_only(self):
        clear = self.read()
        prop = self.result(clear)
        self.assertEqual((clear['cleared'], prop['explicit_clears'], prop['drain_thread']), (1, 1, 0))
        report = struct.pack('<8I', 0x42574e4a, 1, 32, 8, 2, 1, 1, 0)
        self.assertEqual(B.decode(report, prop)['copies'], 1)

    def test_cleanup_on_exit_only(self):
        self.words[4:] = [0] * 20
        self.prop[15] = 31
        self.assertEqual(self.result(self.read()), self.result(None))

    def test_mixed_cleanup(self):
        for index in [4, 5, 8, 9, 11, 17, 18, 19, 22, 23, 24, 25, 26]:
            self.prop[index] *= 2
        self.assertRaises(ValueError, self.result, self.read())
        self.prop[15] = 31
        self.assertEqual(self.result(self.read())['cleared'], 2)

    def test_reject_double_or_foreign_clear(self):
        clear = self.read()
        self.assertRaises(ValueError, self.result, dict(clear, cleared=2))
        self.assertRaises(ValueError, self.result, dict(clear, thread=32))
        self.prop[15] = 31
        self.assertRaises(ValueError, self.result, clear)

    def test_require_release_and_owner(self):
        for index in (0, 1, 2, 3, 4, 5, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 22, 23):
            self.words[index] += 1
            with self.subTest(index=index), self.assertRaises(ValueError):
                self.read()
            self.words[index] -= 1
        self.assertRaises(ValueError, C.decode, bytes(95), self.com)
        with patch.dict(self.com, closed=0), self.assertRaises(ValueError):
            self.read()

    def test_failed_hresult_retains_owner(self):
        self.words[16:18] = [0, 1]
        self.words[21] = 0x8002000d
        self.prop[15] = 31
        self.assertEqual(self.result(self.read())['cleared'], 1)
        self.words[21] = 0
        self.assertRaises(ValueError, self.read)

    def test_early_rejection(self):
        self.words[4:] = [1, 0, 0, 1] + [0] * 16
        self.assertEqual(self.read()['unsupported'], 1)
        self.words[19] = 9
        self.assertRaises(ValueError, self.read)

    def test_property_address_and_generation(self):
        old = B.PROPERTY.read_text('utf8')
        kernel = C.property_owner(old)
        self.assertIn(' mov r8d,56\n call HeapAlloc\n', kernel)
        self.assertLess(kernel.index('mov [rdx+40],rsi'), kernel.index('mov jwg_head,rdx'))
        self.assertIn('mov rax,[rsp+208+56]\n mov [rdx+48],rax', kernel)
        self.assertRaises(ValueError, C.property_owner, kernel)
        self.assertRaises(ValueError, C.property_owner, old * 2)

    def test_selection_and_report(self):
        shared = ('JBP_OLEAUT_INDEX EQU 11\nJII_STRUCTURE TEXTEQU <boom_layout26974>\n'
                  'JII_ADDRESS EQU 8\nJII_BYTES EQU 16\nJII_OS_SIZE EQU 284\n call jsl_match\n'
                  ' JCO_SELECT\n inc jsl_busy\n JPB_DISPATCH\n' + B.PROPERTY.read_text('utf8')
                  + B.KERNEL.read_text('utf8') + 'END\n')
        entry = (' lea rcx,jbs_report_name\n mov DWORD PTR [rsp+40],128\n lea rdx,' + B.REPORT +
                 '\n mov r8d,32\n call WriteFile\n cmp DWORD PTR [boom_vm_entry_written],32\n'
                 ' call CloseHandle\n lea rcx,jrl_report_name\nEND\n')
        proof = dict(verified=True, executed=False, width=24, argument_count=1, module_index=11,
                     export=dict(symbol='VariantClear', dll='oleaut32.dll'))
        changed, report = C.project(shared, entry, proof)
        self.assertIn(' JVC_SELECT\n JCO_SELECT\n', changed)
        self.assertIn(' JVC_DISPATCH\n JPB_DISPATCH\n', changed)
        self.assertEqual(report.count(' mov r8d,96\n'), 1)
        self.assertEqual(report.count(' mov DWORD PTR [rsp+40],128\n'), 2)
        self.assertRaises(ValueError, C.project, changed, report, proof)
        for key, value in [('width', 16), ('argument_count', 2), ('module_index', 10), ('executed', True)]:
            self.assertRaises(ValueError, C.project, shared, entry, {**proof, key: value})


if __name__ == '__main__':
    if len(sys.argv) == 3 and sys.argv[1] == '--prepare-probe':
        out = Path(sys.argv[2])
        out.mkdir(parents=True, exist_ok=True)
        with (out / 'jvc_property.inc').open('x', encoding='utf8', newline='\n') as stream:
            stream.write(C.property_owner(B.PROPERTY.read_text('utf8')))
    else:
        unittest.main()
