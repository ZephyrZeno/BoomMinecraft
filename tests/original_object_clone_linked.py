"""Exercise native Object.clone selection against bytecode and linked pool bytes."""
from hashlib import sha256
import importlib.util
from pathlib import Path
import struct
from types import SimpleNamespace
import unittest


spec = importlib.util.spec_from_file_location(
    'clone_linked', Path(__file__).resolve().parents[1] / 'scripts' / 'original-object-clone-linked.py')
L = importlib.util.module_from_spec(spec)
spec.loader.exec_module(L)


class Image:
    base = 0x140000000
    frames = [(x, x + 16, 4096) for x in (128, 320, 528, 624)]

    def __init__(self):
        self.data = bytearray(2048)
        self.mutable = False

    def at(self, start, size):
        return bytes(self.data[start:start + size])

    def virtual_section(self, start, size):
        return dict(flags=0x20000000 if start < 1024 else int(self.mutable) << 31)


class CloneTests(unittest.TestCase):
    def setUp(self):
        clone = dict(method=8, class_id=2, owner='java/lang/Object', name='clone',
                     descriptor=L.DESC, access=0x104, source_sha256='c' * 64, code_sha256=None, symbol='boom_m8')
        native = dict(id=8, class_id=2, flags=32, loader='bootstrap', class_name=clone['owner'],
                      class_sha256=clone['source_sha256'], name='clone', descriptor=L.DESC, access=0x104)
        roles = dict(clone=clone, CNSE_String_ctor=dict(method=12, symbol='boom_m12', access=1),
                     getName=dict(method=13, symbol='boom_m13', access=1))
        self.meta = dict(roles=roles, original_native_declaration=native, context_bytes=32, native_Frame_ABI=3,
                         pool_bytes=96, pool_abi=1, pool_symbol=L.SOURCE.POOL, service_symbol=L.SOURCE.SERVICE,
                         Cloneable_type=dict(id=3), Throwable_type=dict(id=4), exception_class=5)
        self.symbols = dict(boom_m8=128, boom_m8_native=208, boom_object_clone_service=320,
                            boom_m12=480, boom_m12_body=528, boom_m13=560, boom_m13_body=624,
                            boom_object_clone_pool=1024, boom_trace_method8=1120, boom_t2=1200)
        self.image = Image()
        data = self.image.data
        struct.pack_into('<3si2sI', data, 208, b'\x4c\x8d\x05', 1024 - 215, b'\x41\xb9', 0)
        struct.pack_into('<Bi', data, 221, 0xe9, 320 - 226)
        for entry, body in ((480, 528), (560, 624)):
            struct.pack_into('<Bi', data, entry, 0xe9, body - entry - 5)
        struct.pack_into('<IIQIIQ', data, 1120, 8, 32, Image.base + 1200, 0, 2, 0)
        names = ('boom_heap_ptr', 'boom_runtime_type_map', 'boom_t3', 'boom_java_class_pool',
                 'boom_class5', 'boom_layout5', 'boom_m12', 'boom_m13', 'boom_t4')
        for i, name in enumerate(names):
            self.symbols.setdefault(name, 1232 + i * 8)
        struct.pack_into('<4I10Q', data, 1024, 0x4e4c434f, 1, 96, 0,
                         *(Image.base + self.symbols[n] for n in names), 0)
        self.providers, self.proofs = {}, {}
        for name, loader, exports, frame in (
                (L.NATIVE, L.SOURCE.native_imports, ['boom_m8', 'boom_m8_native'], Image.frames[0]),
                (L.SERVICE, L.SOURCE.service_imports, [L.SOURCE.SERVICE, L.SOURCE.POOL], Image.frames[1])):
            functions, values = loader(self.meta)
            if name == L.NATIVE:
                functions.add('boom_java_check_deep_stack')
            symbols = sorted(functions | values)
            self.providers[name] = dict(complete_non_debug_COFF_equal=True, imports=symbols, exports=exports)
            self.proofs[name] = dict(verified=True, role=name, runtime_function_count=1,
                                     runtime_functions=[frame], external_symbols=symbols.copy(),
                                     all_source_bound_COFF_sections_bytes_relocations_initial_BSS_and_unwind_materialized=True)

    def linked(self):
        return L.verify_linked(self.image, self.symbols, self.meta, self.providers, self.proofs)

    def test_exact_frame_and_pool(self):
        result = self.linked()
        self.assertEqual(result['symbol'], 'boom_m8')
        self.assertFalse(result['executed'])

    def test_bad_pointer_operation_trace_and_callback_body(self):
        for offset in (211, 217, 222, 480, 561, 1024, 1040, 1088, 1112, 1124, 1136):
            with self.subTest(offset=offset), self.assertRaises(ValueError):
                self.image.data[offset] ^= 1
                try:
                    self.linked()
                finally:
                    self.image.data[offset] ^= 1

    def test_readonly_pool(self):
        self.image.mutable = True
        with self.assertRaisesRegex(ValueError, 'read-only'):
            self.linked()

    def test_unverified_or_unguarded_code(self):
        self.proofs[L.NATIVE]['external_symbols'].remove('boom_java_check_deep_stack')
        with self.assertRaisesRegex(ValueError, 'guarded code'):
            self.linked()
        self.meta['original_native_declaration']['loader'] = 'app'
        with self.assertRaisesRegex(ValueError, 'declaration'):
            self.linked()

    def callers(self):
        classes = [dict(id=i, name=name, method_ids=[100 + i], origin=dict(
            loader='app' if i != 2 else 'bootstrap', sha256=('c' if i == 2 else 'd') * 64))
            for i, name in enumerate(('App', 'Other', 'java/lang/Object', 'Parent'))]
        member = dict(owner='java/lang/Object', name='clone', descriptor=L.DESC, interface=False)
        code = b'\x2a\xb7\x00\x01\xb0'
        raw = [SimpleNamespace(name=cls['name'], parent='java/lang/Object',
                               methods=[dict(access=1, name='copy', descriptor=L.DESC)],
                               code=lambda m: dict(bytes=code), cp=[None, (10,)], member=lambda cp: member)
               for cls in classes]
        self.sources = SimpleNamespace(classes=classes, raw=lambda c: raw[c['id']],
                                       lookup=lambda loader, name: next(c for c in classes if c['name'] == name))
        call = dict(caller_class=0, caller_method=100, constant=1, opcode=183, label='boom_m8',
                    kind='native_declaration', resolved_method=8, descriptor=L.DESC, implemented=False)
        self.other = dict(kind='invokedynamic', symbol='other')
        self.front = [self.other, dict(kind='method', symbol='boom_m8', class_id=2, source_sha256='c' * 64,
                                      binding=dict(call, caller_class=1, caller_method=101), method=dict(
                                          id=8, name='clone', descriptor=L.DESC, code_sha256=None,
                                          stage='declaration', assembly_emitted=False, assembly_unit=None))]
        self.method = dict(UID=100, Class=0, declared_slot=0, Class_SHA256='d' * 64,
                           Code_SHA256=sha256(code).hexdigest(), emitted_PCs=[0, 1, 4],
                           bindings=[call], assembly_SHA256='b' * 64, **raw[0].methods[0])
        self.unit = dict(UID=100, complete_COFF_equal=True, imports=['boom_m8'], exports=['boom_m100'],
                         assembly=dict(digest=dict(sha256='b' * 64)))
        return raw, member

    def resolve(self):
        return L.resolve(self.sources, self.front, [self.method], [self.unit], self.linked())

    def test_representative_does_not_replace_physical_caller(self):
        self.callers()
        result = self.resolve()
        self.assertEqual(result['representative']['caller'], 101)
        self.assertEqual(result['callers'][0]['caller'], 100)
        self.assertEqual(result['callers'][0]['PCs'], [1])
        self.assertEqual(result['frontiers'], [self.other])
        self.assertEqual(len(self.front), 2)
        self.assertFalse(result['candidate_linked'])

    def test_array_or_inherited_override_cannot_use_this_path(self):
        raw, member = self.callers()
        member['owner'] = '[I'
        with self.assertRaisesRegex(ValueError, 'array'):
            self.resolve()
        member['owner'] = 'java/lang/Object'
        raw[0].parent = 'Parent'
        raw[3].methods[0]['name'] = 'clone'
        with self.assertRaisesRegex(ValueError, 'Intervening'):
            self.resolve()

    def test_wrong_binding_pc_or_missing_object_import(self):
        self.callers()
        self.unit['imports'].clear()
        with self.assertRaisesRegex(ValueError, 'caller object'):
            self.resolve()
        self.unit['imports'].append('boom_m8')
        self.method['emitted_PCs'] = [0, 4]
        with self.assertRaisesRegex(ValueError, 'compiled clone caller'):
            self.resolve()
        self.method['bindings'][0]['opcode'] = 182
        with self.assertRaisesRegex(ValueError, 'direct original'):
            self.resolve()

    def test_mismatched_representative(self):
        self.callers()
        self.front[1]['binding']['caller_method'] = 100
        with self.assertRaisesRegex(ValueError, 'caller'):
            self.resolve()
