"""Verify the checked BSTR adapter, its Win64 fixture inputs and counters."""
import importlib.util
from pathlib import Path
import struct
import sys
import unittest


spec = importlib.util.spec_from_file_location(
    'jna_wbem_bstr', Path(__file__).resolve().parents[1] / 'scripts/jna-wbem-bstr.py')
S = importlib.util.module_from_spec(spec)
spec.loader.exec_module(S)


def probe_inputs():
    """Generate the two includes for the single-module Win64 fixture."""
    result = {}
    readers = S.readers(S.SCALAR.read_text('utf8'), S.ARRAY.read_text('utf8'))
    for name, code in zip(('bstr_scalar.inc', 'bstr_array.inc'), readers, strict=True):
        result[name] = S.once(code, f'EXTERN {S.SERVICE}:PROC\n', '')
    return result


class BstrTests(unittest.TestCase):
    def setUp(self):
        self.prop = dict(published=1, cleared=1, live=0, thread=31, drain_thread=31)
        self.header = [0x42574e4a, 1, 32, 8]
        self.scalar = S.SCALAR.read_text('utf8')
        self.array = S.ARRAY.read_text('utf8')

    def read(self, *counts):
        return S.decode(struct.pack('<8I', *self.header, *counts), self.prop)

    def test_read_and_copy(self):
        self.assertEqual(self.read(3, 1, 1, 1), dict(attempts=3, lengths=1, copies=1, rejected=1))

    def test_length_without_copy(self):
        self.assertEqual(self.read(1, 1, 0, 0)['copies'], 0)

    def test_refusal_needs_no_owner(self):
        self.prop = {}
        self.assertEqual(self.read(1, 0, 0, 1)['rejected'], 1)

    def test_header_and_size(self):
        self.assertRaises(ValueError, S.decode, bytes(31), self.prop)
        for n in range(4):
            self.header[n] += 1
            self.assertRaises(ValueError, self.read, 1, 1, 0, 0)
            self.header[n] -= 1

    def test_unbalanced_reads(self):
        for counts in [(1, 1, 1, 0), (2, 0, 0, 1)]:
            self.assertRaises(ValueError, self.read, *counts)

    def test_ownership_and_drain(self):
        for name, val in [('published', 0), ('cleared', 0), ('live', 1), ('thread', 0), ('drain_thread', 32)]:
            old = self.prop[name]
            self.prop[name] = val
            with self.subTest(name=name):
                self.assertRaises(ValueError, self.read, 1, 1, 0, 0)
                self.assertRaises(ValueError, self.read, 1, 0, 1, 0)
            self.prop[name] = old

    def test_project_only_once(self):
        scalar, array = S.readers(self.scalar, self.array)
        for body in [scalar, array]:
            self.assertEqual(body.count(' call ' + S.SERVICE + '\n'), 1)
        self.assertRaises(ValueError, S.readers, scalar, array)
        self.assertRaises(ValueError, S.readers, self.scalar * 2, self.array)
        self.assertRaises(ValueError, S.readers, self.scalar, self.array * 2)

    def test_original_bounds_and_release_required(self):
        self.assertRaises(ValueError, S.readers, self.scalar.replace('sub rsp,176', 'sub rsp,160'), self.array)
        for check in ['call boom_heap_contains', 'ja jat_bounds', 'jnz jat_release']:
            self.assertRaises(ValueError, S.readers, self.scalar, self.array.replace(check, 'nop'))

    def test_owner_miss_only(self):
        scalar, array = S.readers(self.scalar, self.array)
        self.assertIn('cmp eax,1\n jne jbs_ordinary', scalar)
        self.assertIn('cmp QWORD PTR [rsp+168],-4', scalar)
        self.assertIn('jne jbs_has_lease\n cmp eax,1\n jne jat_unavailable', array)
        self.assertLess(array.index('call ' + S.SERVICE), array.index('jbs_has_lease:'))
        self.assertLess(array.index('jbs_has_lease:'), array.index('jat_release:'))

    def test_wrong_contract(self):
        proof = dict(verified=True, executed=False, vartype=8, copy_offset=0, byte_length_offset=-4)
        for key, value in [('verified', False), ('executed', True), ('vartype', 0x4008),
                           ('copy_offset', 1), ('byte_length_offset', 0)]:
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, 'Wrong BSTR contract'):
                S.project('', '', self.scalar, self.array, {**proof, key: value})

    def test_single_module_probe(self):
        fixture = (S.PROVIDERS.parent / 'probe/jna_wbem_bstr_probe.asm').read_text('utf8')
        includes = probe_inputs()
        self.assertEqual(len(includes), 2)
        for key, value in includes.items():
            self.assertEqual(fixture.count('include ' + key + '\n'), 1)
            self.assertNotIn('EXTERN ' + S.SERVICE, value)
            self.assertEqual(value.count(' call ' + S.SERVICE), 1)

    def test_report_insertion_and_length(self):
        proof = dict(verified=True, executed=False, vartype=8, copy_offset=0, byte_length_offset=-4)
        shared = S.PROPERTY.read_text('utf8') + 'END\n'
        entry = (' lea rcx,jwg_report_name\n mov DWORD PTR [rsp+40],128\n'
                 ' lea rdx,boom_jna_wbem_property_report\n mov r8d,128\n call WriteFile\n'
                 ' cmp DWORD PTR [boom_vm_entry_written],128\n call CloseHandle\n'
                 ' lea rcx,jrl_report_name\nEND\n')
        owner, report, *_ = S.project(shared, entry, self.scalar, self.array, proof)
        self.assertEqual(owner.count(S.KERNEL.read_text('utf8')), 1)
        self.assertEqual(report.count(' mov DWORD PTR [rsp+40],128\n'), 2)
        self.assertEqual(report.count(' mov r8d,32\n'), 1)
        self.assertEqual(report.count(' cmp DWORD PTR [boom_vm_entry_written],32\n'), 1)
        self.assertRaises(ValueError, S.project, shared, entry.replace('r8d,128', 'r8d,64'),
                          self.scalar, self.array, proof)

    def test_mismatched_original_code(self):
        fake = dict(uid=228368, owner='com/sun/jna/platform/win32/WTypes$BSTR', cls=27838, code='00',
                    name='getValue', descriptor='()Ljava/lang/String;')
        request = dict(verified=True, execution_inferred=False, string_value_observed=False, methods={'228368': fake})
        with self.assertRaisesRegex(ValueError, 'Changed original bytecode'):
            S.qualify(request, {}, dict(verified=True, contract=dict(slot=4)))


if __name__ == '__main__':
    if len(sys.argv) == 3 and sys.argv[1] == '--prepare-probe':
        out = Path(sys.argv[2])
        out.mkdir(parents=True, exist_ok=True)
        for name, source in probe_inputs().items():
            with (out / name).open('x', encoding='utf8', newline='\n') as stream:
                stream.write(source)
    else:
        unittest.main()
