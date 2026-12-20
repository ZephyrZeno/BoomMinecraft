"""Synthetic x64 images for original enum array access, clone and cast checks."""
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import struct
import unittest


spec = spec_from_file_location('enum_link', Path(__file__).resolve().parents[1] / 'scripts/original-enum-values-linked.py')
M = module_from_spec(spec)
spec.loader.exec_module(M)


class Image:
    base = 0x140000000

    def __init__(self):
        self.raw = bytearray(4096)
        self.pool_flags = 0x40000000

    def at(self, offset, length):
        return bytes(self.raw[offset:offset+length])

    def virtual_section(self, offset, length):
        return dict(flags=0x60000000 if offset < 2048 else self.pool_flags)

    def put(self, offset, data):
        self.raw[offset:offset+len(data)] = data
        return offset + len(data)

    def rel(self, offset, opcode, target):
        return self.put(offset, opcode + struct.pack('<i', target - offset - len(opcode) - 4))


class EnumLinkTests(unittest.TestCase):
    def setUp(self):
        image = self.image = Image()
        sym = self.sym = dict(boom_array_clone=128, boom_runtime_cast=136, boom_batch_array_clone_pool=2048,
                              boom_runtime_type_map=2160, boom_heap_ptr=2176)
        image.put(2048, struct.pack('<II3Q', 0x41434C50, 1, image.base + 2176, image.base + 2160, 0))
        self.material = dict(runtime_functions=[])
        self.requests, self.methods, self.entries = [], [], []
        self.delta = dict(selected_methods={}, selected_array_clone_contracts={})
        self.locations = []
        for i in range(2):
            uid, cls, array = 20 + i, 30 + i, 40 + i
            field, target = 2400 + i*8, 2500 + i*64
            entry, start, adapter = 224 + i*256, 256 + i*256, 1024 + i*32
            sym[f'boom_m{uid}'], sym[f'boom_m{uid}_body'] = entry, start
            sym[f'boom_s{cls}_2'], sym[f'boom_t{array}'] = field, target
            label = f'boom_batch_call_{cls}_7_182'
            sym[label] = adapter
            image.rel(adapter, b'\x4c\x8d\x05', 2048)
            image.rel(adapter + 7, b'\x4c\x8d\x0d', target)
            image.rel(adapter + 14, b'\xe9', 128)

            def marker(pos, pc):
                return image.put(pos, b'\xc7\x44\x24\x18' + struct.pack('<I', pc))

            load = marker(start, 0)
            invoke = marker(image.rel(load, b'\x48\x8b\x05', field), 3)
            types = marker(image.rel(invoke, b'\xe8', adapter), 6)
            cast = image.rel(types, b'\x48\x8d\x15', 2160)
            check = image.rel(cast, b'\x4c\x8d\x05', target)
            end = marker(image.rel(check, b'\xe8', 136), 9)
            self.locations.append(dict(load=load, invoke=invoke, types=types, cast=cast, check=check))
            self.material['runtime_functions'].append([start, end, 1])
            desc, code = f'()[Ltest/Enum{i};', bytes.fromhex('b20004b60007c00009b0')
            source, digest = sha256(bytes([cls])).hexdigest(), sha256(code).hexdigest()
            request = dict(method_id=uid, class_id=cls, name='values', descriptor=desc,
                           class_sha256=source, code_sha256=digest)
            self.requests.append(dict(request=request, observed=i == 0, array_slot=2, clone_constant=7))
            binding = dict(label=label, constant=7, caller_class=cls, opcode=182,
                           descriptor='()Ljava/lang/Object;', array_type=array)
            self.methods.append(dict(UID=uid, Class=cls, name='values', descriptor=desc, access=9,
                                     Code_hex=code.hex(), Code_SHA256=digest, Class_SHA256=source,
                                     emitted_PCs=[0, 3, 6, 9], original_handlers=[], deferred_types=[],
                                     bindings=[dict(binding, kind='array_clone', caller_method=uid, resolved_method=None)]))
            self.delta['selected_methods'][str(uid)] = dict(class_id=cls, name='values', descriptor=desc,
                                                           source_sha256=source, code_sha256=digest)
            self.delta['selected_array_clone_contracts'][label] = dict(binding, class_sha256=source,
                                                                      caller_methods=[uid], assembly_unit=0)
            self.entries.append(dict(UID=uid, Class=cls, state=1, entry_RVA=entry, diagnostic_RVA=0))

    def verify(self):
        return M.verify(self.image, self.sym, self.material, self.requests, self.methods, self.delta, self.entries)

    def reject(self):
        with self.assertRaises(ValueError):
            self.verify()

    def prepare_promotions(self):
        self.pending = dict(verified=True, implementation_observed=False, execution_inferred=False,
                            diagnostic_words=[90, 1, 30, 20, 0, 0], addresses={}, linked=[])
        self.changes, self.retired, self.calls = [], [], self.verify()
        for i, entry in enumerate(self.entries):
            uid, cid, slot = entry['UID'], entry['Class'], 70 + i
            entry['index'] = slot
            label = f'boom_m{uid}'
            self.retired.append(label)
            self.pending['addresses'][label] = 80 + 5*i
            self.pending['addresses'][f'boom_diagnostic_row{90+i}'] = 400 + 24*i
            self.pending['linked'].append(dict(UID=uid, Class=cid, row=90+i, slot=slot,
                                               entry_RVA=80+5*i, observed=i == 0))
            self.changes.append(dict(UID=uid, index=slot, old_row=[uid, cid, 9, 2, None, label],
                                     new_row=[uid, cid, 9, 1, label, None]))

    def promotions(self):
        return M.verify_promotions(self.requests, self.pending, self.changes, self.retired, self.entries, self.calls)

    def test_promotions_match_by_identity(self):
        self.prepare_promotions()
        self.changes.reverse()
        self.entries.reverse()
        self.calls.reverse()
        result = self.promotions()
        self.assertEqual(result['observed_pending_UID'], 20)
        self.assertEqual(result['peer_UIDs'], [21])
        self.assertEqual(result['promoted'], 2)
        self.assertFalse(result['execution_inferred'])

    def test_peer_marked_observed(self):
        self.prepare_promotions()
        self.requests[1]['observed'] = self.pending['linked'][1]['observed'] = True
        with self.assertRaisesRegex(ValueError, 'observed peer'):
            self.promotions()

    def test_wrong_previous_diagnostic(self):
        self.prepare_promotions()
        self.pending['diagnostic_words'][3] = 21
        with self.assertRaisesRegex(ValueError, 'observed enum diagnostic'):
            self.promotions()

    def test_invalid_previous_address(self):
        self.prepare_promotions()
        self.pending['addresses']['boom_m21'] += 1
        with self.assertRaisesRegex(ValueError, 'pending enum address'):
            self.promotions()

    def test_aliased_previous_diagnostics(self):
        self.prepare_promotions()
        self.pending['addresses']['boom_diagnostic_row91'] = 400
        with self.assertRaisesRegex(ValueError, 'aliased enum diagnostic'):
            self.promotions()

    def test_wrong_directory_slot(self):
        self.prepare_promotions()
        self.entries[1]['index'] = 70
        with self.assertRaisesRegex(ValueError, 'directory transition'):
            self.promotions()

    def test_changed_access_flags(self):
        self.prepare_promotions()
        self.changes[1]['new_row'][2] = 1
        with self.assertRaisesRegex(ValueError, 'directory transition'):
            self.promotions()

    def test_stale_diagnostic_pointer(self):
        self.prepare_promotions()
        self.entries[1]['diagnostic_RVA'] = 424
        with self.assertRaisesRegex(ValueError, 'linked enum method'):
            self.promotions()

    def test_missing_retirement(self):
        self.prepare_promotions()
        self.retired.pop()
        with self.assertRaisesRegex(ValueError, 'retired enum entries'):
            self.promotions()

    def test_duplicate_change(self):
        self.prepare_promotions()
        self.changes[0] = self.changes[1]
        with self.assertRaisesRegex(ValueError, 'Incomplete'):
            self.promotions()

    def test_crossed_clone_call(self):
        self.prepare_promotions()
        self.calls[0]['label'] = self.calls[1]['label']
        with self.assertRaisesRegex(ValueError, 'linked enum method'):
            self.promotions()

    def test_two_original_methods(self):
        self.methods.reverse()
        self.entries.reverse()
        a, b = self.verify()
        self.assertEqual((a['UID'], b['UID']), (20, 21))
        self.assertEqual((a['call_RVA'], b['cast_RVA']), (self.locations[0]['invoke'], self.locations[1]['check']))
        self.assertEqual((a['clone_RVA'], b['pool_RVA']), (128, 2048))

    def test_foreign_static_field(self):
        self.image.rel(self.locations[0]['load'], b'\x48\x8b\x05', 2408)
        self.reject()

    def test_crossed_adapter(self):
        self.image.rel(self.locations[0]['invoke'], b'\xe8', 1056)
        self.reject()

    def test_wrong_adapter_array(self):
        self.image.rel(1031, b'\x4c\x8d\x0d', 2564)
        self.reject()

    def test_adapter_register(self):
        self.image.raw[1033] = 5
        self.reject()

    def test_jump_to_other_runtime_function(self):
        self.image.rel(1038, b'\xe9', 136)
        self.reject()

    def test_wrong_cast_array(self):
        self.image.rel(self.locations[1]['cast'], b'\x4c\x8d\x05', 2500)
        self.reject()

    def test_wrong_cast_type_map(self):
        self.image.rel(self.locations[1]['types'], b'\x48\x8d\x15', 2176)
        self.reject()

    def test_wrong_cast_function(self):
        self.image.rel(self.locations[0]['check'], b'\xe8', 128)
        self.reject()

    def test_reserved_pool_pointer(self):
        self.image.raw[2072] = 1
        self.reject()

    def test_wrong_pool_heap(self):
        self.image.put(2056, struct.pack('<Q', self.image.base + 2160))
        self.reject()

    def test_mutable_pool(self):
        self.image.pool_flags = 0xc0000000
        self.reject()

    def test_guard_clear_shares_zero_but_not_the_pc_slot(self):
        self.image.put(245, b'\xc7\x84\x24' + struct.pack('<II', 200, 0))
        self.material['runtime_functions'][0][0] = self.sym['boom_m20_body'] = 245
        self.assertEqual(self.verify()[0]['load_RVA'], self.locations[0]['load'])

    def test_duplicate_zero_on_the_pc_slot(self):
        self.image.put(245, b'\xc7\x84\x24' + struct.pack('<II', 24, 0))
        self.material['runtime_functions'][0][0] = self.sym['boom_m20_body'] = 245
        self.reject()

    def test_bad_frame_slot(self):
        self.image.raw[259] += 4
        self.reject()

    def test_wrong_method_identity(self):
        self.methods[0]['Class_SHA256'] = self.methods[1]['Class_SHA256']
        self.reject()

    def test_duplicate_request(self):
        self.requests[0] = self.requests[1]
        self.reject()

    def test_wrong_ready_entry(self):
        self.entries[1]['entry_RVA'] = self.entries[0]['entry_RVA']
        self.reject()

    def test_crossed_contract(self):
        self.delta['selected_array_clone_contracts']['boom_batch_call_30_7_182']['caller_methods'] = [21]
        self.reject()

    def test_aliased_type_descriptors(self):
        self.sym['boom_t41'] = self.sym['boom_t40']
        self.image.rel(1063, b'\x4c\x8d\x0d', 2500)
        self.image.rel(self.locations[1]['cast'], b'\x4c\x8d\x05', 2500)
        self.reject()


if __name__ == '__main__':
    unittest.main()
