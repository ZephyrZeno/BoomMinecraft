"""Portable JNA memory binding and linked-image rejection cases."""
import copy
import importlib.util
from pathlib import Path
import struct
import unittest


spec = importlib.util.spec_from_file_location(
    'test_memory_image', Path(__file__).resolve().parents[1]/'scripts/jna-memory-linked.py')
L = importlib.util.module_from_spec(spec)
spec.loader.exec_module(L)
F = L.F


def sample():
    rows, sites = [], []
    for i, (name, descriptor, access, wrapper, caller_desc) in enumerate(F.METHODS):
        rows.append(dict(method=30+i, class_id=7, owner=F.J.OWNER, name=name, descriptor=descriptor,
                         loader='vanilla-application', source_id=F.J.JAR, class_sha256='b'*64, access=access,
                         operation=3+i, diagnostic_row=None if i else 88))
        call = [dict(opcode=184, operand=dict(Constant=4+i)),
                dict(owner=F.J.OWNER, name=name, descriptor=descriptor, interface=False)]
        sites.append(dict(UID=51+i, name=name, Class=wrapper, descriptor=caller_desc, invocation=call))
    return dict(verified=True, entries=rows, callers=sites, observed_method=30, class_id=7, class_sha256='b'*64)


class Binding(unittest.TestCase):
    def setUp(self):
        self.proof = sample()
        self.retired = dict(retired=[dict(symbol='boom_m30', row=88)])
        self.selection = dict(unprovided_diagnostic_symbols=['boom_m30', 'boom_m12'],
                              selected_methods={}, selected_runtime_provider_natives={})

    def test_project_all_adapters(self):
        prefix = 'option casemap:none\n' + ''.join(p.read_text('utf8') for p in (*F.J.KERNELS, F.IDS.KERNEL))
        out = F.project(prefix + '\nEND\n', self.proof)
        for i in range(3):
            self.assertEqual(out.count(f'boom_m{30+i}_native PROC\n'), 1)
            self.assertIn(f'mov r9d,{i+3}\n jmp {F.SERVICE}', out)
        self.assertEqual(out.count('call boom_native_memory_service\n'), 1)
        self.assertRaises(ValueError, F.project, out, self.proof)
        self.assertRaises(ValueError, F.project, 'option casemap:none\nEND\n', self.proof)

    def test_method_contract(self):
        for key, value in dict(operation=3, access=264, descriptor='(J)J', source_id='different',
                               loader='bootstrap', owner='java/lang/Object', class_id=9, class_sha256='a'*64,
                               diagnostic_row=77, method=30).items():
            with self.subTest(key=key):
                proof = copy.deepcopy(self.proof)
                proof['entries'][1][key] = value
                self.assertRaises(ValueError, F.validate, proof)

    def test_wrong_call(self):
        site = self.proof['callers'][2]
        site['invocation'][0]['opcode'] = 182
        self.assertRaises(ValueError, F.validate, self.proof)
        site['invocation'][0]['opcode'] = 184
        site['invocation'][1]['descriptor'] = '(JJJB)V'
        self.assertRaises(ValueError, F.validate, self.proof)

    def test_precise_retirement(self):
        before = copy.deepcopy(self.selection)
        after = F.install(self.selection, self.proof, {}, self.retired)
        self.assertEqual(self.selection, before)
        self.assertEqual(after['unprovided_diagnostic_symbols'], ['boom_m12'])
        self.assertEqual(set(after['selected_runtime_provider_natives']), {'30', '31', '32'})
        self.assertRaises(ValueError, F.install, after, self.proof, {}, self.retired)

    def test_extra_retirement(self):
        self.retired['retired'].append(dict(symbol='boom_m12', row=123))
        self.assertRaises(ValueError, F.install, self.selection, self.proof, {}, self.retired)

    def test_reject_existing_java_or_native(self):
        for key in ('selected_runtime_provider_natives', 'selected_methods'):
            selection = copy.deepcopy(self.selection)
            selection[key]['32'] = {}
            self.assertRaises(ValueError, F.install, selection, self.proof, {}, self.retired)
        self.selection['unprovided_diagnostic_symbols'].append('boom_m31')
        self.assertRaises(ValueError, F.install, self.selection, self.proof, {}, self.retired)


class Image:
    def __init__(self):
        self.data = bytearray(8192)

    def virtual_section(self, start, size):
        return dict(flags=0x80000000 if start >= 4096 else 0x60000000)

    def at(self, start, size):
        return bytes(self.data[start:start+size])

    def initial_zero(self, start, size):
        return not any(self.at(start, size))


class Relocations(unittest.TestCase):
    def setUp(self):
        self.proof = sample()
        self.image = Image()
        data = self.image.data
        self.symbols = {F.J.MODULE: 4096, F.OWNER: 4352, F.MEMORY: 3680, F.SERVICE: 2048, 'boom_m51_body': 128}
        frames = [(2048, 2060, 0)]
        self.mat = dict(verified=True, role='JNA-Context32-shared-library', runtime_functions=frames,
                        all_source_bound_COFF_sections_bytes_relocations_initial_BSS_and_unwind_materialized=True)
        self.old = dict(verified=True, caller=self.proof['callers'][0], target=dict(UID=30), diagnostic=88,
                        symbols={'boom_m51_body': 100, 'boom_m30': 1000}, observed_return_RVA=122,
                        rel32=(b'\xe8'+struct.pack('<i', 878)).hex())
        self.spans = []

        def put(at, code):
            self.spans.append(range(at, at+len(code)))
            data[at:at+len(code)] = code

        put(145, b'\xe8'+struct.pack('<i', 512-150))
        put(2048, b'\x48\x8d\x05'+struct.pack('<i', 4352-2055)+b'\xe8'+struct.pack('<i', 3680-2060))
        for i in range(3):
            method = 'boom_m'+str(30+i)
            entry = 512+i*256
            leaf = entry+32
            self.symbols[method] = entry
            self.symbols[method+'_native'] = leaf
            self.symbols['boom_trace_method'+str(30+i)] = 3600+8*i
            frames.append((entry, entry+12, 0))
            put(entry, b'\x4c\x8d\x05'+struct.pack('<i', 3600+8*i-entry-7)+b'\xe8'+struct.pack('<i', 20))
            put(leaf, b'\x4c\x8d\x05'+struct.pack('<i', 4096-leaf-7)+b'\x41\xb9'+struct.pack('<I', i+3)
                + b'\xe9'+struct.pack('<i', 2048-leaf-18))

    def verify(self):
        return L.verify(self.image, self.symbols, self.proof, self.old, self.mat)

    def test_relocated_call_site(self):
        result = self.verify()
        self.assertEqual(result['allocation_call_offset'], 17)
        self.assertEqual(len(result['adapters']), 3)
        self.assertFalse(result['native_execution_inferred'])

    def test_all_reference_bytes(self):
        self.verify()
        for span in self.spans:
            for i in span:
                with self.subTest(offset=i):
                    self.image.data[i] ^= 1
                    self.assertRaises(ValueError, self.verify)
                    self.image.data[i] ^= 1

    def test_wrong_prior_target(self):
        self.old['symbols']['boom_m30'] += 1
        self.assertRaises(ValueError, self.verify)

    def test_dirty_state(self):
        for i in (4096, 4143, 4352, 4479):
            self.image.data[i] = 1
            self.assertRaises(ValueError, self.verify)
            self.image.data[i] = 0

    def test_unwind_ambiguity(self):
        self.mat['runtime_functions'].append(self.mat['runtime_functions'][0])
        self.assertRaises(ValueError, self.verify)

    def test_executable_state(self):
        self.symbols[F.OWNER] = 3072
        self.assertRaises(ValueError, self.verify)


if __name__ == '__main__':
    unittest.main()
