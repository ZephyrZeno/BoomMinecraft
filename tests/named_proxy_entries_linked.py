"""Exercise the linked entry behind the shared invokeinterface fixture."""
from hashlib import sha256
import importlib.util
from pathlib import Path
import struct
import unittest

import named_interface_call_path as fixture


spec = importlib.util.spec_from_file_location('named_entries', Path(__file__).resolve().parents[1] /
                                             'scripts' / 'named-proxy-entries-linked.py')
ENTRIES = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ENTRIES)


class NamedEntries(unittest.TestCase):
    def setUp(self):
        self.image = image = fixture.ProxyCalls()
        image.setUp()
        self.paths = image.project()
        image.image(True)
        image.symbols.update(boom_m301_body=432, boom_mhn_call_target_pool=800)
        image.frames.append((432, 460, 0))
        struct.pack_into('<Bb', image.data, 416, 0xeb, 14)
        struct.pack_into('<4I', image.data, 800, 0x5443484d, 1, 128, 1)
        struct.pack_into('<Q', image.data, 848, image.base+928)
        struct.pack_into('<4I2Q', image.data, 928, 301, 81, 17, 1, image.base+416, 0)
        self.member = dict(method_uid=301, declared_slot=0, access=17, name='query',
                           descriptor='(J)V', Code_SHA256='a'*64)
        self.catalog = dict(schema='ordinary_named_member_catalogue_append_v1',
                            ClassRows64=[dict(type_id=81, first_method_uid=301, declared_method_count=1)],
                            members=[self.member])
        self.directory = dict(schema='mhn_raw_Java_call_target_source_v1', ABI=1, pool_bytes=128,
                              row_bytes=32, rows=[[301, 81, 17, 1, 'boom_m301', None]])

    def verify(self):
        return ENTRIES.verify(self.image, self.image.symbols, self.paths, self.catalog, self.directory)

    def interface(self, name='query', descriptor='(J)V', *, access=0x401, flags=0x601):
        def utf(value):
            data = value.encode('ascii')
            return struct.pack('>BH', 1, len(data)) + data

        # The second method has the same descriptor and a different name.
        header = struct.pack('>IHHH', 0xcafebabe, 0, 65, 8)
        pool = (utf('Service') + struct.pack('>BH', 7, 1) + utf('java/lang/Object')
                + struct.pack('>BH', 7, 3) + utf(name) + utf(descriptor) + utf('close'))
        data = (header + pool + struct.pack('>6H', flags, 2, 4, 0, 0, 2)
                + struct.pack('>9H', access, 5, 6, 0, 0x401, 7, 6, 0, 0))
        source = dict(id=3, method_ids=[63, 64], name='Service', access=flags,
                      origin=dict(sha256=sha256(data).hexdigest()))
        for part in ('parent', 'candidate'):
            for site in self.paths[part]['sites'].values():
                site['dispatch'].update(resolved_owner=3, resolved_index=0)
        return {3: (source, data)}

    def linked(self, interfaces):
        return ENTRIES.verify(self.image, self.image.symbols, self.paths, self.catalog, self.directory,
                              interfaces=interfaces)

    def test_shared_interface_declaration(self):
        proof = self.linked(self.interface())
        self.assertEqual(proof['declarations'], {'20': dict(owner=3, index=0, resolved_method=63,
                                                           name='query', descriptor='(J)V', target=301)})
        self.assertEqual(len(proof['calls']['calls']), 3)
        self.assertFalse(proof['execution_inferred'])

    def test_same_descriptor_different_method(self):
        self.member['name'] = 'close'
        self.assertRaises(ValueError, self.linked, self.interface())

    def test_changed_interface_declaration(self):
        for changes in [dict(name='remove'), dict(descriptor='(I)V'), dict(flags=0x401),
                        dict(access=0x009), dict(access=0x002)]:
            with self.subTest(changes=changes):
                self.assertRaises(ValueError, self.linked, self.interface(**changes))

    def test_wrong_interface_owner_or_index(self):
        for field, value in [('resolved_index', 1), ('resolved_index', -1), ('resolved_index', 2),
                             ('resolved_index', False), ('resolved_owner', 4)]:
            with self.subTest(field=field, value=value):
                interfaces = self.interface()
                for part in ('parent', 'candidate'):
                    site = next(iter(self.paths[part]['sites'].values()))
                    site['dispatch'][field] = value
                self.assertRaises(ValueError, self.linked, interfaces)

    def test_changed_declaration_source(self):
        for changes in [dict(method_ids=[64, 63]), dict(method_ids=[63]), dict(method_ids=[63, 63]),
                        dict(name='Other'), dict(id=4), dict(origin=dict(sha256='0' * 64))]:
            with self.subTest(changes=changes):
                interfaces = self.interface()
                interfaces[3][0].update(changes)
                self.assertRaises(ValueError, self.linked, interfaces)

    def test_missing_interface_bytes(self):
        self.interface()
        self.assertRaises(ValueError, self.linked, {})

    def test_shared_target(self):
        proof = self.verify()
        self.assertFalse(proof['execution_inferred'])
        self.assertEqual(len(proof['calls']['calls']), 3)
        self.assertEqual(proof['entries'], [dict(uid=301, name='query', descriptor='(J)V',
                                                 entry=416, body=432, kind='jump', directory_index=0)])

    def test_near_jump(self):
        struct.pack_into('<Bi', self.image.data, 416, 0xe9, 11)
        self.assertEqual(self.verify()['entries'][0]['body'], 432)

    def test_wrong_branch_inside_correct_body(self):
        self.image.data[417] += 1
        self.assertRaises(ValueError, self.verify)

    def test_wrong_unwind_start(self):
        self.image.frames[-1] = (431, 460, 0)
        self.assertRaises(ValueError, self.verify)

    def test_directory_points_to_body_instead_of_entry(self):
        struct.pack_into('<Q', self.image.data, 944, self.image.base + 432)
        self.assertRaises(ValueError, self.verify)

    def test_other_receiver_even_if_both_directories_agree(self):
        self.directory['rows'][0][1] = 82
        struct.pack_into('<I', self.image.data, 932, 82)
        self.assertRaises(ValueError, self.verify)

    def test_duplicate_uid(self):
        self.directory['rows'].append(self.directory['rows'][0].copy())
        struct.pack_into('<I', self.image.data, 812, 2)
        self.image.data[960:992] = self.image.data[928:960]
        self.assertRaises(ValueError, self.verify)

    def test_unrelated_method(self):
        self.directory['rows'][0][0] = 302
        self.assertRaises(ValueError, self.verify)

    def test_multiple_classes_in_single_receiver_append(self):
        self.catalog['ClassRows64'].append(self.catalog['ClassRows64'][0].copy())
        self.assertRaises(ValueError, self.verify)

    def test_slot_mismatch(self):
        self.member['declared_slot'] = 1
        self.assertRaises(ValueError, self.verify)

    def test_incompatible_descriptor(self):
        self.member['descriptor'] = '(I)V'
        self.assertRaises(ValueError, self.verify)

    def test_member_is_not_a_concrete_virtual_implementation(self):
        for flags in (0, 2, 4, 9, 0x101, 0x401):
            with self.subTest(flags=flags):
                self.member['access'] = flags
                self.assertRaises(ValueError, self.verify)

    def test_lost_old_receiver(self):
        self.paths['parent']['tables']['20']['rows'] = [dict(receiver=15, target=99, error=0)]
        self.assertRaises(ValueError, self.verify)

    def test_missing_code(self):
        self.member['Code_SHA256'] = None
        self.assertRaises(ValueError, self.verify)


if __name__ == '__main__':
    unittest.main()
