"""Check PC-zero and multi-call evidence using in-memory x64 trace frames."""
import importlib.util
from pathlib import Path
import struct
from types import SimpleNamespace
import unittest


spec = importlib.util.spec_from_file_location(
    'steps', Path(__file__).resolve().parents[1] / 'scripts/original-method-steps-linked.py')
M = importlib.util.module_from_spec(spec)
spec.loader.exec_module(M)


class MethodSteps(unittest.TestCase):
    def setUp(self):
        self.symbols = dict(boom_m12_body=256, ensure=32, allocate=900, initialize=1024)
        self.pcs = [0, 3, 4, 7]
        self.calls = [dict(caller=12, PC=p, end_PC=n, label=l) for p, n, l in
                      [(0, 3, 'ensure'), (0, 3, 'allocate'), (4, 7, 'initialize')]]
        self.flags = 0x60000020
        self.make_frame(272)

    def make_frame(self, slot):
        self.asm = ''.join(f'boom_m12_body_L{pc}:\n    mov DWORD PTR [rsp+{slot}], {pc}\n' for pc in self.pcs)
        self.body = b'\x48\xc7\x84\x24\xf8\x00\x00\x00\x00\x00\x00\x00'
        self.prefix = (b'\xc7\x84\x24' + struct.pack('<i', slot) if slot > 127
                       else b'\xc7\x44\x24' + bytes([slot]))
        self.call_sites = []
        for pc in self.pcs:
            self.body += self.prefix + struct.pack('<I', pc)
            for row in self.calls:
                if row['PC'] == pc:
                    address = 256 + len(self.body)
                    self.call_sites.append(address)
                    self.body += b'\xe8' + struct.pack('<i', self.symbols[row['label']] - address - 5)
            self.body += b'\x90'
        self.frames = [(256, 256 + len(self.body), 0)]

    def at(self, start, size):
        self.assertEqual(start, 256)
        return self.body[:size]

    def virtual_section(self, start, size):
        return dict(flags=self.flags)

    def check(self):
        return M.verify(self, self.symbols, dict(runtime_functions=self.frames),
                        dict(UID=12, emitted_PCs=self.pcs), self.asm, self.calls)

    def test_zero_prologue_and_two_ordered_calls(self):
        for slot in (48, 128, 272):
            self.make_frame(slot)
            self.assertEqual([r['call_RVA'] for r in self.check()], self.call_sites)

    def test_reordered_helpers(self):
        self.calls[:2] = self.calls[1::-1]
        self.assertRaises(ValueError, self.check)

    def test_different_slot_and_missing_middle_pc(self):
        saved = self.asm
        self.asm = self.asm.replace('rsp+272', 'rsp+264', 1)
        self.assertRaises(ValueError, self.check)
        self.asm = saved
        self.body = self.body.replace(self.prefix + struct.pack('<I', 3), b'\x90' * 11)
        self.assertRaises(ValueError, self.check)

    def test_duplicate_pc_zero_in_trace_slot(self):
        self.body = self.body.replace(self.prefix + struct.pack('<I', 3), self.prefix + bytes(4))
        self.assertRaises(ValueError, self.check)

    def test_successor_must_be_adjacent(self):
        self.calls[0]['end_PC'] = 4
        self.assertRaises(ValueError, self.check)

    def test_wrong_target_or_method(self):
        self.symbols['ensure'] += 1
        self.assertRaises(ValueError, self.check)
        self.symbols['ensure'] -= 1
        self.calls[-1]['caller'] += 1
        self.assertRaises(ValueError, self.check)

    def test_invalid_or_duplicate_code_frame(self):
        self.flags |= 0x80000000
        self.assertRaises(ValueError, self.check)
        self.flags = 0x60000020
        self.frames *= 2
        self.assertRaises(ValueError, self.check)

    def object_fixture(self):
        # Two neighboring callers share the same adapter. Only the middle body belongs to UID 12.
        self.calls[-1]['label'] = 'ensure'
        self.make_frame(48)
        code = bytearray(b'\xe8\0\0\0\0' + self.body + b'\xe8\0\0\0\0')
        labels = ['ensure', *(r['label'] for r in self.calls), 'ensure']
        offsets = [1, *(addr - 256 + 6 for addr in self.call_sites), len(code) - 4]
        relocs = []
        for offset, label in zip(offsets, labels, strict=True):
            code[offset:offset + 4] = bytes(4)
            relocs.append((offset, 4, 4, (label, 0, 0, 32, 2)))
        public = {'boom_m12_body': ('boom_m12_body', 5, 1, 32, 2),
                  'boom_m13': ('boom_m13', len(code) - 5, 1, 32, 2)}
        section = dict(size=len(code), flags=self.flags)
        coff = SimpleNamespace(public=public, sections={1: section}, relocations=lambda _: reversed(relocs),
                               bytes=lambda _, start, size: bytes(code[start:start+size]))
        return coff, relocs, code

    def qualify(self, coff):
        return M.qualify_relocations(coff, dict(UID=12, emitted_PCs=self.pcs), self.asm, self.calls)

    def local_fixture(self, forward=False):
        self.calls[1]['label'] = 'allocate'
        coff, relocs, code = self.object_fixture()
        dest = len(code) - 5 if forward else 0
        label = 'boom_m13' if forward else 'boom_m11'
        coff.public[label] = (label, dest, 1, 32, 2)
        self.calls[1]['label'] = label
        at = relocs.pop(2)[0]
        struct.pack_into('<i', code, at, dest - at - 4)
        return coff, relocs, code, at

    def qualify_local(self, coff):
        return M.qualify_relocations(coff, dict(UID=12, emitted_PCs=self.pcs), self.asm, self.calls,
                                      local_targets={self.calls[1]['label']})

    def test_grouped_forward_and_backward_calls_among_imports(self):
        for forward in (False, True):
            coff, _, _, _ = self.local_fixture(forward)
            self.assertEqual([r['body_offset'] + 256 for r in self.qualify_local(coff)], self.call_sites)
            self.assertRaises(ValueError, self.qualify, coff)

    def test_grouped_call_must_reach_exact_entry(self):
        coff, _, code, at = self.local_fixture()
        code[at] ^= 1
        self.assertRaises(ValueError, self.qualify_local, coff)

    def test_grouped_call_rejects_jump_and_overlapping_relocation(self):
        coff, relocs, code, at = self.local_fixture()
        code[at - 1] = 0xe9
        self.assertRaises(ValueError, self.qualify_local, coff)
        code[at - 1] = 0xe8
        relocs.append((at + 3, 4, 4, ('unrelated', 0, 0, 32, 2)))
        self.assertRaises(ValueError, self.qualify_local, coff)

    def test_grouped_entry_must_be_public_code_in_same_section(self):
        coff, _, _, _ = self.local_fixture()
        for fields in [(2, 32, 2), (1, 0, 2), (1, 32, 3)]:
            coff.public['boom_m11'] = ('boom_m11', 0, *fields)
            self.assertRaises(ValueError, self.qualify_local, coff)

    def test_grouped_call_cannot_use_an_import_instead(self):
        coff, _, _ = self.object_fixture()
        coff.public['allocate'] = ('allocate', 0, 1, 32, 2)
        self.assertRaises(ValueError, self.qualify_local, coff)

    def test_object_calls_survive_linking(self):
        coff, _, _ = self.object_fixture()
        self.calls = self.qualify(coff)
        self.assertEqual([r['body_offset'] + 256 for r in self.calls], self.call_sites)
        self.assertEqual([r['call_RVA'] for r in self.check()], self.call_sites)
        self.calls[-1]['body_offset'] += 1
        self.assertRaises(ValueError, self.check)

    def test_missing_repeated_call_and_duplicate_relocation(self):
        coff, relocs, _ = self.object_fixture()
        relocs.pop(-2)
        self.assertRaises(ValueError, self.qualify, coff)
        relocs.insert(-1, relocs[1])
        self.assertRaises(ValueError, self.qualify, coff)

    def test_call_must_match_pc_and_target(self):
        coff, relocs, _ = self.object_fixture()
        self.calls[-1].update(PC=3, end_PC=4)
        self.assertRaises(ValueError, self.qualify, coff)
        self.calls[-1].update(PC=4, end_PC=7)
        relocs[2] = (*relocs[2][:3], relocs[1][-1])
        self.assertRaises(ValueError, self.qualify, coff)

    def test_reject_other_relocations_and_local_targets(self):
        for fields in [(3, 4, ('ensure', 0, 0, 32, 2)), (4, 8, ('ensure', 0, 0, 32, 2)),
                       (4, 4, ('ensure', 0, 1, 32, 2)), (4, 4, ('ensure', 1, 0, 32, 2))]:
            with self.subTest(fields=fields):
                coff, relocs, _ = self.object_fixture()
                relocs[1] = (relocs[1][0], *fields)
                self.assertRaises(ValueError, self.qualify, coff)

    def test_reject_jump_addend_and_writable_code(self):
        for relative, value in [(-1, 0xe9), (0, 1)]:
            coff, relocs, code = self.object_fixture()
            code[relocs[1][0] + relative] = value
            self.assertRaises(ValueError, self.qualify, coff)
        coff, _, _ = self.object_fixture()
        coff.sections[1]['flags'] |= 0x80000000
        self.assertRaises(ValueError, self.qualify, coff)
