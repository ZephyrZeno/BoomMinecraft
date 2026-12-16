"""Checked Java wide-string calls and direct Win64 assembly bindings."""
from copy import deepcopy
import importlib.util
from pathlib import Path
import struct
from types import SimpleNamespace
import unittest


spec = importlib.util.spec_from_file_location(
    'wide_read', Path(__file__).resolve().parents[1] / 'scripts/jna-wide-string-read.py')
W = importlib.util.module_from_spec(spec)
spec.loader.exec_module(W)


class WideRead(unittest.TestCase):
    def setUp(self):
        self.members = {
            1: dict(owner=W.F.POINTER, name='peer', descriptor='J'),
            2: dict(owner=W.J.OWNER, name=W.NAME, descriptor=W.NATIVE, interface=False),
            5: dict(owner=W.MEMORY, name='boundsCheck', descriptor='(JJ)V', interface=False),
            6: dict(owner=W.F.POINTER, name=W.NAME, descriptor=W.SIGNATURE, interface=False)}
        self.raw = SimpleNamespace(member=self.members.get)
        self.pointer = bytes.fromhex('2a 2a b4 0001 1f b8 0002 b0')
        self.memory = bytes.fromhex('2a 1f 09 b6 0005 2a 1f b7 0006 b0')
        def row(cid, name, size, refs, fields):
            values = []
            for owner, number, field, desc, offset, width in fields:
                values.append(dict(member=dict(owner=owner, index=number, name=field, descriptor=desc),
                                   offset=offset, storage_bytes=width, reference=desc.startswith(('L', '['))))
            return dict(name=name, class_id=cid, source_sha256='3'*64,
                        defining_loader='bootstrap' if name == W.STRING else 'vanilla-application',
                        candidate={'class': cid, 'payload_bytes': size, 'reference_prefix': refs, 'fields': values})

        cleaner = (7, 2, 'cleanable', 'Lcom/sun/jna/internal/Cleaner$Cleanable;', 0, 8)
        layouts = {
            W.F.POINTER: row(6, W.F.POINTER, 8, 0, [(6, 1, 'peer', 'J', 0, 8)]),
            W.MEMORY: row(7, W.MEMORY, 24, 1, [cleaner, (6, 1, 'peer', 'J', 8, 8), (7, 3, 'size', 'J', 16, 8)]),
            W.STRING_MEMORY: row(8, W.STRING_MEMORY, 32, 2, [
                cleaner, (8, 0, 'this$0', 'Lcom/sun/jna/NativeString;', 8, 8),
                (6, 1, 'peer', 'J', 16, 8), (7, 3, 'size', 'J', 24, 8)]),
            W.STRING: row(9, W.STRING, 14, 1, [
                (9, 0, 'value', '[B', 0, 8), (9, 2, 'hash', 'I', 8, 4),
                (9, 1, 'coder', 'B', 12, 1), (9, 3, 'hashIsZero', 'Z', 13, 1)])}
        shape = dict(class_id=9, source_sha256='3'*64, payload_bytes=14, reference_prefix=1,
                     fields=4, value_offset=0, coder_offset=12, hash_offset=8, hash_is_zero_offset=13)
        pointer = dict(UID=21, class_id=6, name=W.NAME, descriptor=W.SIGNATURE,
                       source_sha256='3'*64, code_sha256='4'*64)
        item = dict(method=30, class_id=3, access=264, owner=W.J.OWNER, name=W.NAME,
                    descriptor=W.NATIVE, class_sha256='a'*64, loader='vanilla-application',
                    source_id=W.J.JAR, operation=1, width=2)
        edge = dict(PC=6, opcode=184, constant=2, target=30, defining_class=3,
                    member=self.members[2], kind='native', caller=21)
        self.proof = dict(verified=True, class_id=3, class_sha256='a'*64, entries=[item],
                          calls=[dict(edge=edge, Code_SHA256='4'*64, descriptor=W.SIGNATURE)],
                          layouts=layouts, shape=shape, compact=True, pointer=pointer,
                          pointer_id=6, pointer_sha256='3'*64,
                          memory=dict(pointer, UID=22, class_id=7))
        self.selection = dict(selected_methods={}, selected_runtime_provider_natives={},
                              unprovided_diagnostic_symbols=['boom_m22'])

    def test_original_wrapper_and_native_call(self):
        self.assertEqual(W.check_pointer(self.raw, self.pointer), 2)
        W.check_memory(self.raw, self.memory)
        for check, code in ((W.check_pointer, self.pointer), (W.check_memory, self.memory)):
            for index in range(len(code)):
                changed = bytearray(code)
                changed[index] ^= 1
                with self.subTest(check=check, index=index), self.assertRaises(ValueError):
                    check(self.raw, changed)

    def test_no_substitution_for_bounds_or_native_method(self):
        self.members[5]['name'] = 'skipCheck'
        self.members[2]['name'] = 'getString'
        with self.assertRaises(ValueError):
            W.check_memory(self.raw, self.memory)
        with self.assertRaises(ValueError):
            W.check_pointer(self.raw, self.pointer)
        with self.assertRaises(ValueError):
            W.validate(self.proof)

    def test_concrete_receiver_and_java_string_offsets(self):
        W.validate(self.proof)
        for name in self.proof['layouts']:
            changed = deepcopy(self.proof)
            changed['layouts'][name]['candidate']['fields'][-1]['offset'] += 1
            with self.subTest(name=name), self.assertRaises(ValueError):
                W.validate(changed)
        for key in ('class_id', 'coder_offset', 'hash_offset', 'value_offset', 'reference_prefix'):
            changed = deepcopy(self.proof)
            changed['shape'][key] += 1
            with self.subTest(key=key), self.assertRaises(ValueError):
                W.validate(changed)
        self.proof['compact'] = False
        with self.assertRaises(ValueError):
            W.validate(self.proof)

    def test_empty_and_completed_reports(self):
        header = (0x4452574a, 1, 64, 2)
        self.assertEqual(W.decode(struct.pack('<4I', *header) + bytes(48)), W.empty_report())
        data = struct.pack('<12IQ2I', *header, 5, 8, 6, 6, 2, 3, 1, 1, 11, 2, 0)
        self.assertEqual(W.decode(data), dict(completed=5, rejected=8, borrowed=6, released=6,
                                              latin=2, utf16=3, empty=1, unterminated=1,
                                              units=11, pointer_scans=2))

    def test_reject_bad_header_counts_and_leaked_leases(self):
        values = [0x4452574a, 1, 64, 2, 1, 0, 1, 1, 1, 0, 0, 0, 2, 0, 0]
        for i, invalid in enumerate([0, 2, 16, 4, 0, None, 2, 0, 0, 1, 1, 1, 0, 2, 1]):
            if invalid is None:
                continue
            changed = list(values)
            changed[i] = invalid
            with self.subTest(index=i), self.assertRaises(ValueError):
                W.decode(struct.pack('<12IQ2I', *changed))
        with self.assertRaises(ValueError):
            W.decode(bytes(63))

    def test_install_and_collision(self):
        prior = deepcopy(self.selection)
        result = W.install(self.selection, self.proof, 'binding')
        self.assertEqual(self.selection, prior)
        self.assertEqual(result['selected_runtime_provider_natives']['30']['family'], 'jna_wide_read')
        with self.assertRaises(ValueError):
            W.install(result, self.proof, 'again')
        self.selection['unprovided_diagnostic_symbols'].append('boom_m30')
        with self.assertRaises(ValueError):
            W.install(self.selection, self.proof, 'collision')

    def test_assembly_resolves_concrete_types_and_runtime(self):
        source = W.project(self.proof)
        self.assertNotIn('JWR_', source)
        for cid in (6, 7, 8, 9):
            self.assertIn(f'EXTERN boom_layout{cid}:BYTE', source)
            self.assertIn(f'lea rax,boom_layout{cid}' if cid != 9 else 'lea rdx,boom_layout9', source)
        self.assertEqual(source.count('call boom_native_memory_service'), W.OWNER_CALLS)
        for name in ('boom_heap_contains', 'boom_object_check', 'boom_object_new', 'boom_heap_alloc'):
            self.assertIn(f'EXTERN {name}:PROC', source)
            self.assertIn(f'call {name}', source)

    def test_report_writer_preserves_wbem_and_refuses_duplicate(self):
        previous = ('jwr_report_name WORD 0\n lea rcx,jbp_report_name\n lea rdx,boom_jna_invoke_pointer_report\n'
                    ' mov r8d,96\n call WriteFile\n cmp DWORD PTR [boom_vm_entry_written],96\n'
                    ' call boom_main_jimage_write_report\nEND\n')
        emitted = W.project_entry(previous)
        self.assertIn('jwr_report_name WORD 0', emitted)
        self.assertIn('lea rdx,' + W.REPORT + '\n mov r8d,64', emitted)
        self.assertEqual(emitted.count(' call WriteFile\n'), 2)
        with self.assertRaises(ValueError):
            W.project_entry(emitted)


if __name__ == '__main__':
    unittest.main()
