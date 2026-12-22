"""Offline AMD64 exception-provider checks. The heap is intentionally uninitialized."""
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import struct
import unittest


spec = spec_from_file_location('provider_image', Path(__file__).resolve().parents[1] /
                               'scripts/class-resolution-provider-image.py')
API = module_from_spec(spec)
spec.loader.exec_module(API)


class ProviderImageTests(unittest.TestCase):
    def setUp(self):
        origin = dict(source_id='jdk:java.base', loader='bootstrap', sha256='a' * 64)
        owners = {name: dict(class_id=i, origin=origin.copy()) for i, name in
                  enumerate([API.STRING, API.CNFE, API.NCDFE, API.THROWABLE])}
        callbacks = {}
        self.selection = dict(selected_methods={})
        for uid, (role, owner, name, desc) in enumerate([
            ('CNFE_String', API.CNFE, '<init>', '(Ljava/lang/String;)V'),
            ('NCDFE_String', API.NCDFE, '<init>', '(Ljava/lang/String;)V'),
            ('Throwable_initCause', API.THROWABLE, 'initCause', '(Ljava/lang/Throwable;)Ljava/lang/Throwable;'),
            ('Throwable_getCause', API.THROWABLE, 'getCause', '()Ljava/lang/Throwable;')
        ], 1):
            cid = owners[owner]['class_id']
            code = b'\xb1' if name == '<init>' else b'\x01\xb0'
            digest = sha256(code).hexdigest()
            callbacks[role] = dict(owner=owner, class_id=cid, name=name, descriptor=desc, method_id=uid,
                                   normal_entry=f'boom_m{uid}', access=1 if name == '<init>' else 33,
                                   original_Class_SHA256=origin['sha256'], Code_hex=code.hex(), Code_SHA256=digest)
            self.selection['selected_methods'][str(uid)] = dict(class_id=cid, name=name, descriptor=desc,
                                                               source_sha256=origin['sha256'], code_sha256=digest)
        self.original = dict(classes=owners, original_java=list(callbacks.values()), callbacks=callbacks)
        self.symbols = {n: i * 256 for i, n in enumerate(sorted(API.required_symbols(self.original)), 1)}
        self.base, self.iats, self.frame_starts = 0x140000000, {}, set()
        self.data, self.sections = {}, {}
        def place(name, blob, section):
            addr = self.symbols[name]
            self.data[addr] = bytearray(blob)
            self.sections[addr] = section

        for name in API.RUNTIME:
            place(name, b'\xff\x25' + struct.pack('<i', 4096), '.text')
            self.iats[name] = self.symbols[name] + 4102
        for row in callbacks.values():
            name = row['normal_entry']
            place(name, API._normal_entry(row, self.symbols), '.text')
            self.frame_starts.add(self.symbols[name + '_body'])
            self.frame_starts.add(self.symbols[name])
        for cid in (0, 1, 2):
            header = struct.pack('<II16xQ', 0x434c4153, 2, cid)
            place('boom_class' + str(cid), header, '.data')
            if cid:
                place('boom_layout' + str(cid), struct.pack('<II16x', 0x4f424a43, 2), '.rdata')
        place('boom_runtime_type_map', struct.pack('<II', 0x52545950, 2), '.data')
        place('boom_t3', struct.pack('<II', 0x54595045, 1), '.rdata')
        place(API.STRINGS, struct.pack('<II', 0x4a534c50, 1), '.data')
        place(API.HEAP, bytes(8), '.data')
        platform = bytearray(112)
        struct.pack_into('<II', platform, 0, 0x50524f50, 2)
        for at, name in ((16, API.HEAP), (24, API.STRINGS), (104, 'boom_java_string_literal')):
            struct.pack_into('<Q', platform, at, self.base + self.symbols[name])
        place(API.PLATFORM, platform, '.data')

    def virtual_section(self, at, size):
        return dict(name=self.sections[at])

    def at(self, address, size):
        return self.data[address][:size]

    def verify(self):
        return API.verify(self, self.symbols, self.original, self.selection)

    def test_static_image_cannot_authorize_missing_class_exceptions(self):
        result = self.verify()
        self.assertEqual(result['target_symbols'][96], 'boom_m3')
        self.assertEqual(result['normal_entries'], 4)
        for field in ('live_heap_checked', 'loader_bound', 'negative_proof_qualified',
                      'resolution_pool_installed', 'executed'):
            self.assertFalse(result[field])

    def test_class_and_layout_addresses_must_not_alias_or_move_sections(self):
        self.sections[self.symbols['boom_class1']] = '.rdata'
        self.assertRaises(ValueError, self.verify)
        self.sections[self.symbols['boom_class1']] = '.data'
        self.symbols['boom_layout2'] = self.symbols['boom_layout1']
        self.assertRaises(ValueError, self.verify)

    def test_reject_call_redirection_or_changed_class_id(self):
        for key, offsets in [('boom_m3', [38, 57, 84, 119, 124]), ('boom_m1', [1]),
                             ('boom_class1', [24]), (API.PLATFORM, [16, 24, 104])]:
            block = self.data[self.symbols[key]]
            for offset in offsets:
                block[offset] ^= 1
                self.assertRaises(ValueError, self.verify)
                block[offset] ^= 1

    def test_monitor_entry_may_not_bypass_the_import_table(self):
        self.iats['boom_monitor_enter'] += 1
        self.assertRaises(ValueError, self.verify)

    def test_original_class_and_code_are_required(self):
        self.selection['selected_methods']['3']['code_sha256'] = '1' * 64
        self.assertRaises(ValueError, self.verify)
        self.original['classes'][API.NCDFE]['origin']['loader'] = 'vanilla-application'
        self.assertRaises(ValueError, API.bindings, self.original)

    def test_missing_unwind_or_synchronized_flag_fails(self):
        self.frame_starts.remove(self.symbols['boom_m3_body'])
        self.assertRaises(ValueError, self.verify)
        self.original['callbacks']['Throwable_initCause']['access'] = 1
        self.assertRaises(ValueError, API.bindings, self.original)


if __name__ == '__main__':
    unittest.main()
