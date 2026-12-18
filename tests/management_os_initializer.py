"""Check the Win64 native initializer admission, call bindings and cold state."""
import copy
import hashlib
import struct
import unittest
from unittest.mock import patch

import management_extension
from management_library import Image, load


L = load('management-os-linked')
O = L.OS
CODE = bytes.fromhex('bb0001 59 b70002 b30003 b80004 b1')
DIGEST = hashlib.sha256(CODE).hexdigest()
TRACE = 'boom_trace_method17 DWORD 17,32\n QWORD OFFSET boom_t9\n DWORD 0,9\n QWORD 0\n'


class Original:
    fields = [dict(name='psapiLock', access=10, descriptor='Ljava/lang/Object;')]

    def __init__(self):
        self.methods = [dict(name='initialize0', descriptor='()V', access=0x10a),
                        dict(name='<clinit>', descriptor='()V', access=8)]
        self.refs = {2: dict(owner='java/lang/Object', name='<init>', interface=False, descriptor='()V'),
                     3: dict(owner=O.OWNER, name='psapiLock', descriptor='Ljava/lang/Object;'),
                     4: dict(owner=O.OWNER, name='initialize0', descriptor='()V', interface=False)}

    def class_name(self, index):
        return 'java/lang/Object' if index == 1 else None

    def member(self, index):
        return self.refs[index]

    def code(self, method):
        return dict(bytes=CODE) if method['name'] == '<clinit>' else None


class Admission(unittest.TestCase):
    def setUp(self):
        self.cls = dict(id=9, method_ids=[17, 18], origin=dict(sha256='a' * 64))
        self.raw = Original()
        self.owner = dict(class_id=9, name=O.OWNER, source_sha256='a' * 64,
                          initializer=dict(method=18, code_sha256=DIGEST, assembly_emitted=True),
                          fields=[dict(Original.fields[0], index=0, reference=True, declared_storage_bytes=8)])
        self.selection = dict(selected_classes=[self.owner], selected_runtime_provider_natives={},
                              unprovided_diagnostic_symbols=['boom_m17', 'boom_m99'],
                              selected_methods={'18': dict(class_id=9, name='<clinit>', descriptor='()V',
                                                           code_sha256=DIGEST, source_sha256='a' * 64)})
        self.binding = dict(label='boom_m17', kind='native_declaration', caller_class=9, caller_method=18,
                            constant=4, opcode=184, resolved_method=17, descriptor='()V', implemented=False)
        row = dict(class_id=9, source_sha256='a' * 64, symbol='boom_m17', binding=self.binding,
                   method=dict(id=17, name='initialize0', descriptor='()V', code_sha256=None))
        self.calls = {'boom_m17': [(row, [10])]}

    def qualify(self, trace=TRACE):
        with patch.object(O, 'original', return_value=self.raw):
            return O.qualify(self.cls, b'', self.selection, trace, self.calls, management_extension.proof())

    def test_install_preserves_other_entries(self):
        p = self.qualify()
        self.assertEqual(O.checked(p), (9, 17))
        before = copy.deepcopy(self.selection)
        current = O.install(self.selection, p, 'source')
        self.assertEqual(self.selection, before)
        self.assertEqual(current['unprovided_diagnostic_symbols'], ['boom_m99'])
        self.assertEqual(current['selected_runtime_provider_natives']['17']['family'], 'VM_management_ext')
        self.assertRaises(ValueError, O.install, current, p, 'source')

    def test_access_and_trace(self):
        self.assertRaises(ValueError, self.qualify, TRACE * 2)
        self.assertRaises(ValueError, self.qualify, TRACE.replace('32', '16'))
        for flags in (0x102, 0x109, 0x8):
            self.raw.methods[0]['access'] = flags
            self.assertRaises(ValueError, self.qualify)

    def test_uses_selected_call_site(self):
        for key, bad in [('opcode', 182), ('caller_method', 17), ('constant', 3), ('implemented', True)]:
            with patch.dict(self.binding, {key: bad}), self.assertRaises(ValueError):
                self.qualify()
        self.calls['boom_m17'][0][1].append(13)
        self.assertRaises(ValueError, self.qualify)

    def test_original_lock_and_native_references(self):
        for i in (2, 3, 4):
            with patch.dict(self.raw.refs[i], owner='other'), self.assertRaises(ValueError):
                self.qualify()
        self.owner['fields'][0]['reference'] = False
        self.assertRaises(ValueError, self.qualify)

    def test_reject_stale_initializer(self):
        p = self.qualify()
        self.selection['selected_methods']['18']['code_sha256'] = '0' * 64
        self.assertRaises(ValueError, self.qualify)
        self.assertRaises(ValueError, O.install, self.selection, p, 'source')

    def test_one_adapter_only(self):
        asm = O.adapter_unit(self.qualify())
        self.assertEqual(asm.count('call InitOnceExecuteOnce'), 1)
        self.assertEqual(asm.count('call GetCurrentProcess'), 1)
        self.assertEqual(asm.count('call InitializeCriticalSection'), 1)
        self.assertIn('lea r8,boom_management_ext_library_module\n mov r9d,0\n jmp ' + O.SERVICE, asm)
        self.assertIn('cmp QWORD PTR [rbx+16],0\n jne mos_done', asm)
        self.assertNotIn('boom_m18 PROC', asm)
        self.assertNotIn('CloseHandle', asm)


class LinkedImage(Image):
    def virtual_section(self, rva, size):
        if 512 <= rva and rva + size <= 576:
            return dict(flags=0xc0000000)
        return super().virtual_section(rva, size)


class LinkedInitializer(unittest.TestCase):
    def setUp(self):
        inputs = Admission()
        inputs.setUp()
        self.p = inputs.qualify()
        image = self.image = LinkedImage()
        names = self.names = {key: 2400 + i * 128 for i, key in enumerate(sorted(L.symbols(self.p) | set(L.WIN32)))}
        names.update({O.STATE: 512, O.X.MODULE: 128, 'boom_management_interface': 256})
        struct.pack_into('<3I', image.data, 128, 0x444f4d42, 1, 5)
        struct.pack_into('<Q', image.data, 176, image.base + 256)

        def frame(name, refs):
            pos = start = names[name]
            for opcode, target in refs:
                end = pos + len(opcode) + 4
                image.data[pos:end] = opcode + struct.pack('<i', target - end)
                pos = end
            image.frames.append((start, pos, 0))

        lea = b'\x48\x8d\x0d'
        frame('boom_m17', [(lea, names['boom_class9']), (b'\x4c\x8d\x05', names['boom_trace_method17']),
                           (b'\xe8', names['boom_m17_native'])])
        frame(O.SERVICE, [(b'\x48\x8d\x05', 128), (lea, 512), (b'\x48\x8d\x15', names[O.CALLBACK]),
                          (b'\xe8', names[L.WIN32[2]])])
        frame(O.CALLBACK, [(b'\xe8', names[L.WIN32[0]]), (b'\x48\x89\x05', 520), (lea, 528),
                           (b'\xe8', names[L.WIN32[1]])])
        stub = names['boom_m17_native']
        struct.pack_into('<3si7si', image.data, stub, b'\x4c\x8d\x05', 128 - stub - 7,
                         b'\x41\xb9\0\0\0\0\xe9', names[O.SERVICE] - stub - 18)

    def test_linked_initializer(self):
        result = L.verify(self.image, self.names, self.p)
        self.assertEqual(result['state_RVA'], 512)
        self.assertFalse(result['execution_inferred'])

    def test_state_and_call_corruption(self):
        for pos in (136, 176, 512, 520, 528, 575, self.names['boom_m17_native'] + 9,
                    self.names[O.SERVICE] + 10, self.names[O.CALLBACK] + 8):
            with self.subTest(pos=pos):
                modified = copy.deepcopy(self.image)
                modified.data[pos] ^= 1
                self.assertRaises(ValueError, L.verify, modified, self.names, self.p)

    def test_import_identity(self):
        for name in L.WIN32:
            with patch.dict(self.names, {name: self.names[name] + 1}), self.assertRaises(ValueError):
                L.verify(self.image, self.names, self.p)
