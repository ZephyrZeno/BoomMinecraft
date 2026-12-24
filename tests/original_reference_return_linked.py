"""Check class provenance and object returns using small class files and Win64 byte sequences."""
from hashlib import sha256
from struct import pack
import unittest
from unittest.mock import Mock

from original_static_int_linked import reference_sample
from original_static_lambda import load


R = load('original-reference-return-linked')
VALUE = 'Lpkg/Value;'


def method_class(cid, uid, name, method, target, member, *, field=False, descriptor=VALUE,
                 tag=None, access=None, last=176, receiver=False, result=VALUE):
    """Generate a class with one method returning this or using constant 6."""
    def utf(text):
        return pack('>BH', 1, len(text)) + text.encode('ascii')

    tag = (9 if field else 10) if tag is None else tag
    access = (9 if field else 1) if access is None else access
    locals_count = 0 if field else 1
    typ = '()' + result
    pool = (utf(target) + pack('>BH', 7, 1) + utf(member) + utf(descriptor if field else typ)
            + pack('>BHH', 12, 3, 4) + pack('>BHH', tag, 2, 5) + utf(name)
            + pack('>BH', 7, 7) + utf('java/lang/Object') + pack('>BH', 7, 9)
            + utf(method) + utf(typ) + utf('Code'))
    code = bytes([42, last]) if receiver else bytes([178 if field else 184, 0, 6, last])
    body = pack('>HHI', 1, locals_count, len(code)) + code + bytes(4)
    blob = (pack('>IHHH', 0xcafebabe, 0, 52, 14) + pool + pack('>5H', 33, 8, 10, 0, 0)
            + pack('>6HI', 1, access, 11, 12, 1, 13, len(body)) + body + bytes(2))
    digest = sha256(blob).hexdigest()
    cls = dict(id=cid, name=name, access=33, method_ids=[uid], origin=dict(loader='example', sha256=digest))
    row = dict(Class=cid, UID=uid, declared_slot=0, name=method, descriptor=typ, access=access,
               Class_SHA256=digest, Code_SHA256=sha256(code).hexdigest(), Code_hex=code.hex(),
               emitted_PCs=[0, len(code) - 1], max_stack=1, max_locals=locals_count, original_handlers=[])
    return row, cls, blob


def sample(*, field_type='Lpkg/Holder;', parent='pkg/Value', target='pkg/Reader', name='get', **kw):
    _, classes, blobs, directory = reference_sample(field_type, owner='pkg/Holder', parent=parent)
    caller, classes[1], blobs[1] = method_class(1, 10, 'pkg/Forward', 'read', target, name, **kw)
    getter, classes[2], blobs[2] = method_class(2, 20, 'pkg/Reader', 'get', 'pkg/Holder',
                                              'x', field=True, descriptor=field_type)
    return caller, getter, classes, blobs, directory


class OriginalPair(unittest.TestCase):
    def test_singleton_subclass(self):
        row = R.project(*sample())
        self.assertEqual((row['caller'], row['owner'], row['symbol'], row['root_index']),
                         (20, 7, 'boom_s7_0', 2))

    def test_exact_field_type(self):
        self.assertEqual(R.project(*sample(field_type=VALUE))['descriptor'], VALUE)

    def test_unrelated_field_type(self):
        with self.assertRaises(ValueError):
            R.project(*sample(parent='pkg/Other'))

    def test_static_call_identity(self):
        for change in (dict(target='pkg/Other'), dict(name='other'), dict(tag=11)):
            with self.subTest(change=change), self.assertRaises(ValueError):
                R.project(*sample(**change))

    def test_invalid_caller(self):
        for change in (dict(last=172), dict(access=9), dict(access=33)):
            with self.subTest(change=change), self.assertRaises(ValueError):
                R.project(*sample(**change))

    def test_separate_loader(self):
        args = sample()
        args[2][1]['origin']['loader'] = 'other'
        with self.assertRaises(ValueError):
            R.project(*args)

    def test_original_code_boundaries(self):
        for key, value in [('emitted_PCs', [0, 2, 3]), ('max_locals', 2), ('original_handlers', [{}])]:
            args = sample()
            args[0][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                R.project(*args)

    def test_registered_root(self):
        args = sample()
        args[-1]['rows'][0]['root_index'] = 4
        with self.assertRaises(ValueError):
            R.project(*args)


class ReferenceFlow(unittest.TestCase):
    start = 0x5000

    def fixture(self, static=False, symbols=None, *, receiver=False):
        uid, pc_slot, frame, slot, spill = (20, 224, 264, 192, 248) if static else (10, 232, 280, 200, 256)
        self.method = dict(UID=uid, max_locals=int(not static), emitted_PCs=[0, 3])
        self.symbols = {}
        self.assembly = ''
        self.body = bytearray.fromhex('4881ec') + pack('<I', frame)

        def emit(hexadecimal):
            self.body.extend(bytes.fromhex(hexadecimal))

        def relative(prefix, name):
            emit(prefix)
            address = self.symbols.setdefault(name, symbols[name] if symbols is not None
                                              else 0x3000 + 0x100 * len(self.symbols))
            self.body.extend(pack('<i', address - self.start - len(self.body) - 4))

        def marker(pc):
            self.assembly += f'boom_m{uid}_body_L{pc}:\n    mov DWORD PTR [rsp+{pc_slot}], {pc}\n'
            emit('c78424')
            self.body.extend(pack('<II', pc_slot, pc))

        def stack(opcode, offset):
            emit(opcode)
            self.body.extend(pack('<I', offset))

        if receiver:
            self.method['emitted_PCs'] = [0, 1]
            self.kwargs = dict(receiver=True)
            emit('48894c2430 48c78424 d0000000 00000000 48899424 08010000')
            emit('81790c 80000000 7218 81790c 00010000 0f83 cc000000')
            relative('e8', 'boom_java_check_deep_stack')
            emit('0f82 c1000000 ff410c')
            relative('488d0d', 'boom_trace_pool')
            stack('488d9424', 208)
            relative('4c8d05', 'boom_trace_method10')
            emit('4c8b4c2430')
            relative('e8', 'boom_trace_enter')
            emit('85c0 7417 4c8b542430 41c74204 00000000 41c74208 0a000000 eb43')
            emit('488b9424 08010000 488b02 48898424 c0000000')
        marker(0)
        if receiver:
            stack('488b8424', 192)
        elif static:
            self.kwargs = dict(field=dict(owner=7, symbol='boom_s7_0'))
            relative('488d0d', 'boom_class7')
            emit('488b542430')
            relative('e8', 'boom_class_ensure32')
            emit('85c0 7417 4c8b542430 41c74204 00000000 41c74208 14000000 eb24')
            relative('488b05', 'boom_s7_0')
        else:
            self.kwargs = dict(target=20)
            emit('488b4c2430 488d542440')
            relative('e8', 'boom_m20')
            emit('4c8b542430 41833a00 751d')
        stack('48898424', slot)
        marker(1 if receiver else 3)
        stack('488b8424', slot)
        emit('eb0c 488b4c2430')
        relative('e8', 'boom_exception_materialize')
        emit('33c0')
        stack('48898424', spill)
        relative('488d0d', 'boom_trace_pool')
        stack('488d9424', pc_slot - 24)
        emit('4c8b442430')
        relative('e8', 'boom_trace_leave')
        stack('488b8424', spill)
        emit('4c8b542430 41ff4a0c eb1e')
        if receiver:
            emit('4c8b542430 41c702 0a000000 41c74204 00000000 41c74208 0a000000 33c0')
        else:
            self.body.extend(bytes(30))
        stack('4881c4', frame)
        emit('c3')

    def flow(self):
        return R._flow(bytes(self.body), self.start, self.symbols, self.method, self.assembly, **self.kwargs)

    def test_aligned_frames(self):
        for static in [False, True]:
            self.fixture(static)
            row = self.flow()
            self.assertEqual(row['result_bits'], 64)
            self.assertTrue(row['producer_RVA'] < row['return_RVA'] < row['throw_RVA'])
            self.assertEqual(row['epilogue_RVA'], self.start + len(self.body) - 8)

    def test_relocations(self):
        for static in [False, True]:
            self.fixture(static)
            for name in self.symbols:
                self.symbols[name] += 1
                with self.subTest(name=name), self.assertRaises(ValueError):
                    self.flow()
                self.symbols[name] -= 1

    def test_throw_and_return_branches(self):
        for op in ['751d', 'eb24', '7417', 'eb0c', 'eb1e']:
            self.fixture(static=op in ('eb24', '7417'))
            self.body[self.body.index(bytes.fromhex(op)) + 1] -= 1
            with self.subTest(op=op), self.assertRaises(ValueError):
                self.flow()

    def test_reference_width(self):
        for op in ['48898424', '488b8424', '488b05']:
            self.fixture(static=True)
            self.body[self.body.rindex(bytes.fromhex(op))] = 0x40
            with self.subTest(op=op), self.assertRaises(ValueError):
                self.flow()

    def test_win64_frame(self):
        for offset in (3, -5, -1):
            self.fixture()
            self.body[offset] ^= 8
            with self.subTest(offset=offset), self.assertRaises(ValueError):
                self.flow()

    def test_wrong_spill(self):
        self.fixture()
        self.body[self.body.rindex(bytes.fromhex('488b8424')) + 4] += 8
        with self.assertRaises(ValueError):
            self.flow()

    def test_missing_return_marker(self):
        self.fixture()
        self.assembly = self.assembly.split('boom_m10_body_L3:')[0]
        with self.assertRaises(ValueError):
            self.flow()


class ReceiverReturn(unittest.TestCase):
    def setUp(self):
        self.method, self.cls, self.blob = method_class(
            1, 10, 'pkg/Value', 'self', 'pkg/Reader', 'unused', receiver=True)
        self.method.update(bindings=[], deferred_types=[])
        fixture = ReferenceFlow()
        fixture.fixture(receiver=True)
        self.body = fixture.body
        self.assembly = fixture.assembly
        self.start = fixture.start
        self.entry = bytes.fromhex('eb00')
        self.symbols = dict(fixture.symbols, boom_m10=self.start - 2, boom_m10_body=self.start)
        self.frame_starts = [self.start]
        self.frames = [(self.start, self.start + len(self.body), 0x6100)]
        material = dict(verified=True, runtime_function_count=1, runtime_functions=self.frames.copy(),
                        all_source_bound_COFF_sections_bytes_relocations_initial_BSS_and_unwind_materialized=True)
        self.record = dict(verified=True, materialization=material)

    def virtual_section(self, rva, size):
        return dict(flags=0x20000000)

    def at(self, rva, size):
        offset = rva - self.start + 2
        return (self.entry + self.body)[offset:offset+size]

    def verify(self, **kwargs):
        return R.verify_receiver(self, self.symbols, self.record, self.method, self.assembly,
                                 self.cls, self.blob, **kwargs)

    def widened(self, result=VALUE):
        self.method, self.cls, self.blob = method_class(
            1, 10, 'pkg/Child', 'self', 'pkg/Reader', 'unused', receiver=True, result=result)
        self.method.update(bindings=[], deferred_types=[])
        sources = Mock(spec=['lookup', 'assignable'])
        sources.lookup.return_value = self.cls
        sources.assignable.return_value = True
        return sources

    def test_widened_uses_defining_loader(self):
        sources = self.widened()
        result = self.verify(sources=sources)
        sources.lookup.assert_called_once_with('example', 'pkg/Child')
        sources.assignable.assert_called_once_with('example', 'Lpkg/Child;', VALUE)
        self.assertEqual(result['receiver']['result_bits'], 64)
        self.assertFalse(result['execution_inferred'])

    def test_widened_unrelated_type(self):
        sources = self.widened()
        sources.assignable.return_value = False
        self.assertRaises(ValueError, self.verify, sources=sources)

    def test_widened_other_definition(self):
        sources = self.widened()
        for owner in (None, dict(self.cls, id=2), dict(self.cls, origin=dict(self.cls['origin'], loader='other'))):
            with self.subTest(owner=owner):
                sources.lookup.return_value = owner
                self.assertRaises(ValueError, self.verify, sources=sources)
        sources.assignable.assert_not_called()

    def test_widened_missing_loader(self):
        sources = self.widened()
        del self.cls['origin']['loader']
        self.assertRaises(ValueError, self.verify, sources=sources)
        sources.lookup.assert_not_called()

    def test_widened_invalid_result(self):
        for result in ('I', 'V', '[Lpkg/Value;', 'Lpkg/Value', 'Lpkg/Value;I'):
            with self.subTest(result=result):
                sources = self.widened(result)
                self.assertRaises(ValueError, self.verify, sources=sources)
                sources.assignable.assert_not_called()

    def test_widened_wrong_return_spill(self):
        sources = self.widened()
        self.body[self.body.index(bytes.fromhex('488b8424 00010000'))] = 0x40
        self.assertRaises(ValueError, self.verify, sources=sources)

    def test_returns_original_receiver(self):
        result = self.verify()
        self.assertTrue(result['verified'])
        self.assertFalse(result['execution_inferred'])
        self.assertEqual(result['receiver']['result_bits'], 64)
        self.assertLess(result['receiver']['producer_RVA'], result['receiver']['return_RVA'])

    def test_wrong_original(self):
        self.blob += b'0'
        self.assertRaises(ValueError, self.verify)

    def test_different_slot_or_body(self):
        for change in (dict(declared_slot=-1), dict(UID=11), dict(Class=2), dict(name='other'),
                       dict(access=9), dict(Code_hex='01b0'), dict(Code_SHA256='0' * 64),
                       dict(max_stack=2), dict(max_locals=2), dict(emitted_PCs=[0, 2]),
                       dict(deferred_types=[2]), dict(original_handlers=[{}]), dict(bindings=[{}])):
            with self.subTest(change=change), self.assertRaises(ValueError):
                R._receiver_source(dict(self.method, **change), self.cls, self.blob)

    def test_wrong_return_type(self):
        row, cls, blob = method_class(1, 10, 'pkg/Other', 'self', 'pkg/Reader', 'unused', receiver=True)
        self.assertRaises(ValueError, R._receiver_source, dict(row, bindings=[], deferred_types=[]), cls, blob)

    def test_static_method(self):
        row, cls, blob = method_class(1, 10, 'pkg/Value', 'self', 'pkg/Reader', 'unused', receiver=True, access=9)
        self.assertRaises(ValueError, R._receiver_source, dict(row, bindings=[], deferred_types=[]), cls, blob)

    def test_changed_origin(self):
        self.cls['origin']['transformed'] = True
        self.assertRaises(ValueError, self.verify)

    def test_wrong_entry(self):
        self.entry = bytes.fromhex('eb01')
        self.assertRaises(ValueError, self.verify)

    def test_wrong_argument_or_local(self):
        for pattern in ('48899424 08010000', '488b9424 08010000', '488b02', '48898424 c0000000',
                        '488b8424 c0000000', '48898424 c8000000', '488b8424 c8000000'):
            with self.subTest(pattern=pattern):
                code = bytes.fromhex(pattern)
                at = self.body.index(code) + len(code) - 1
                self.body[at] ^= 1
                self.assertRaises(ValueError, self.verify)
                self.body[at] ^= 1

    def test_truncated_return(self):
        self.body[self.body.index(bytes.fromhex('488b8424 00010000'))] = 0x40
        self.assertRaises(ValueError, self.verify)

    def test_wrong_linked_helper(self):
        for name in self.symbols:
            if not name.startswith('boom_m'):
                with self.subTest(name=name):
                    self.symbols[name] += 1
                    self.assertRaises(ValueError, self.verify)
                    self.symbols[name] -= 1

    def test_guard_or_trace_exit(self):
        for pattern in ('7218', '0f82 c1000000', 'eb43', 'eb1e', '41c702 0a000000'):
            with self.subTest(pattern=pattern):
                code = bytes.fromhex(pattern)
                at = self.body.index(code) + len(code) - 1
                self.body[at] ^= 1
                self.assertRaises(ValueError, self.verify)
                self.body[at] ^= 1

    def test_stale_unwind_data(self):
        self.frames[0] = (self.start, self.start + len(self.body) + 1, 0x6100)
        self.assertRaises(ValueError, self.verify)


class LinkedObjects(unittest.TestCase):
    """Exercise the full verifier with a caller and a previously linked static getter."""

    def setUp(self):
        args = sample()
        self.caller, self.getter = args[:2]
        self.field = R.project(*args)
        self.symbols = dict(boom_m10=0x4000, boom_m10_body=0x4100,
                            boom_m20=0x5000, boom_m20_body=0x5100,
                            boom_class2=0x6000, boom_class7=0x6200, boom_s7_0=0x7010,
                            boom_trace_pool=0x7100, boom_unsafe_static_rows=0x7400,
                            boom_probe_static_roots=0x7000, boom_probe_static_root_count=0x7700,
                            boom_class_ensure32=0x3100, boom_exception_materialize=0x3200,
                            boom_trace_leave=0x3300)
        self.base = 0x140000000
        self.data = bytearray(0x8000)
        self.frames = []
        self.frame_starts = []

        def write(at, code, unwind=None):
            self.data[at:at+len(code)] = code
            if unwind:
                self.frames.append((at, at + len(code), unwind))
                self.frame_starts.append(at)

        caller, getter = ReferenceFlow(), ReferenceFlow()
        caller.start, getter.start = 0x4100, 0x5100
        caller.fixture(symbols=self.symbols)
        getter.fixture(static=True, symbols=self.symbols)
        self.left, self.right = caller.assembly, getter.assembly
        write(0x4000, b'\xe9' + pack('<i', 0x4100 - 0x4005))
        write(0x4100, caller.body, 0x6100)
        wrapper = bytearray.fromhex('4883ec48 48894c2430 4889542438 488d0d')

        def target(address):
            wrapper.extend(pack('<i', address - 0x5000 - len(wrapper) - 4))

        target(0x6000)
        wrapper.extend(bytes.fromhex('488b542430 e8'))
        target(0x3100)
        wrapper.extend(bytes.fromhex('85c0 7404 33c0 eb0f 488b4c2430 488b542438 e8'))
        target(0x5100)
        wrapper.extend(bytes.fromhex('4883c448 c3'))
        write(0x5000, wrapper, 0x6110)
        write(0x5100, getter.body, 0x6120)
        write(0x7400, pack('<6IQ2I', 42, 7, 0, 9, 8, 1, self.base + 0x7010, 2, 24))
        write(0x7700, pack('<Q', 4))

        def record(name, frames):
            facts = dict(verified=True, runtime_function_count=len(frames), runtime_functions=frames,
                         all_source_bound_COFF_sections_bytes_relocations_initial_BSS_and_unwind_materialized=True)
            return dict(verified=True, EXE='current', object=dict(path=name), materialization=facts)

        self.new = record('forward.obj', self.frames[:1])
        self.old = record('read.obj', self.frames[1:])

    def virtual_section(self, rva, size):
        flags = 0x20000000 if 0x4000 <= rva < 0x6000 else 0x80000000 if rva == 0x7010 else 0
        return dict(flags=flags)

    def at(self, rva, size):
        return bytes(self.data[rva:rva+size])

    def verify(self):
        return R.verify_separate(self, self.symbols, self.new, self.old, self.caller, self.getter,
                                 self.left, self.right, self.field)

    def test_retained_getter(self):
        result = self.verify()
        self.assertTrue(result['separate_objects'])
        self.assertEqual(result['field']['cell_RVA'], 0x7010)
        self.assertEqual(result['static_entry_RVA'], 0x5000)
        self.assertFalse(result['execution_inferred'])

    def test_same_unit_compatibility(self):
        result = R.verify(self, self.symbols, dict(runtime_functions=self.frames), self.caller,
                          self.getter, self.left + self.right, self.field)
        self.assertFalse(result['separate_objects'])
        self.assertEqual(result['getter'], self.verify()['getter'])

    def test_mixed_images(self):
        self.old['EXE'] = 'prior'
        with self.assertRaises(ValueError):
            self.verify()

    def test_same_object_reused(self):
        self.old['object'] = self.new['object']
        with self.assertRaises(ValueError):
            self.verify()

    def test_unverified_object(self):
        self.old['materialization']['verified'] = False
        with self.assertRaises(ValueError):
            self.verify()

    def test_bad_unwind_record(self):
        lo, hi, unwind = self.frames[-1]
        self.old['materialization']['runtime_functions'][-1] = (lo, hi, unwind + 8)
        with self.assertRaises(ValueError):
            self.verify()

    def test_frame_overlap(self):
        self.old['materialization']['runtime_functions'].append(self.frames[0])
        self.old['materialization']['runtime_function_count'] += 1
        with self.assertRaises(ValueError):
            self.verify()

    def test_wrong_object_owns_body(self):
        self.old, self.new = self.new, self.old
        with self.assertRaises(ValueError):
            self.verify()

    def test_mixed_assembly(self):
        self.right = self.left
        with self.assertRaises(ValueError):
            self.verify()

    def test_retained_reference_truncated(self):
        self.data[self.data.index(bytes.fromhex('488b05'), 0x5100)] = 0x40
        with self.assertRaises(ValueError):
            self.verify()

    def test_stale_root_cell(self):
        self.data[0x7400 + 24] ^= 8
        with self.assertRaises(ValueError):
            self.verify()


if __name__ == '__main__':
    unittest.main()
