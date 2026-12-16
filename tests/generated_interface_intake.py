"""Exercise class-file selection and metadata binding without starting a VM."""
import copy
import importlib.util
from pathlib import Path
from struct import pack
from types import SimpleNamespace
import unittest


spec = importlib.util.spec_from_file_location(
    'intake', Path(__file__).resolve().parents[1] / 'scripts/generated-interface-intake.py')
M = importlib.util.module_from_spec(spec)
spec.loader.exec_module(M)


def class_bytes(name, parent, interfaces, flags):
    names = [name, parent, *interfaces]
    data = pack('>IHHH', 0xcafebabe, 0, 65, len(names) * 2 + 1)
    for i, text in enumerate(names):
        data += pack('>BH', 1, len(text)) + text.encode('ascii') + pack('>BH', 7, 2 * i + 1)
    data += pack('>HHHH', flags, 2, 4, len(interfaces))
    return data + b''.join(pack('>H', 6 + i * 2) for i in range(len(interfaces))) + bytes(6)


class Intake(unittest.TestCase):
    def setUp(self):
        parent = 'java/lang/reflect/Proxy'
        self.files = {'proxy': class_bytes('p/Generated', parent, ['p/Top'], 17)}
        sha = M.F.A.digest(self.files['proxy'])
        self.record = dict(class_file='proxy', raw_class_name='p/Generated', source_sha256=sha,
                           class_mirror=dict(loader=2, module=6, superclass=0),
                           type=dict(ancestors=list(range(6))))
        self.members = dict(class_name='p/Generated', Class_SHA256=sha,
                            lookup_loader=2, lookup_module=6, captured_interface_holders=[4, 2, 1, 3, 5])
        self.rows = [dict(id=0, name=parent, origin=dict(loader='bootstrap'), access=1)]
        self.links = dict(original_types=[])
        for uid, name, supers in [(1, 'Base', []), (2, 'Left', ['Base']), (3, 'Right', ['Base']),
                                  (4, 'Top', ['Left', 'Right'])]:
            direct = ['p/' + item for item in supers]
            raw = class_bytes('p/' + name, 'java/lang/Object', direct, 0x601)
            self.files[uid] = raw
            self.rows.append(dict(id=uid, name='p/' + name, interfaces=direct, access=0x601,
                                  origin=dict(loader='vanilla-application', sha256=M.F.A.digest(raw))))
            self.links['original_types'].append(dict(runtime_type_id=uid, class_file=uid))
        self.rows.append(dict(id=5, name='java/io/Serializable', access=0x601,
                              origin=dict(loader='bootstrap')))

    def collect(self):
        def checked(ref):
            return SimpleNamespace(read_bytes=lambda: self.files[ref])
        return M.collect(checked, self.record, self.members, self.rows, self.links)

    def test_diamond_reuses_class_files_and_excludes_superclass_interfaces(self):
        before = copy.deepcopy((self.rows, self.links, self.members))
        self.links['original_types'].reverse()
        result = self.collect()
        self.links['original_types'].reverse()
        self.assertEqual([r['Classfile'] for r in result], [1, 2, 3, 4])
        self.assertEqual(result[-1]['interfaces'], [2, 3])
        self.assertEqual(before, (self.rows, self.links, self.members))

    def test_bootstrap_shadow_is_not_replaced_by_an_application_class(self):
        self.rows.append(dict(id=6, name='p/Base', origin=dict(loader='bootstrap')))
        with self.assertRaisesRegex(ValueError, 'absent'):
            self.collect()

    def test_missing_and_duplicate_link(self):
        item = self.links['original_types'].pop(0)
        with self.assertRaisesRegex(ValueError, 'absent'):
            self.collect()
        self.links['original_types'].extend([item, item])
        with self.assertRaisesRegex(ValueError, 'duplicate'):
            self.collect()

    def test_wrong_class_bytes(self):
        self.files[3] = self.files[2]
        with self.assertRaisesRegex(ValueError, 'bytes'):
            self.collect()

    def test_changed_original_declarations(self):
        self.rows[4]['interfaces'].reverse()
        with self.assertRaisesRegex(ValueError, 'declarations'):
            self.collect()

    def test_wrong_proxy_identity(self):
        for key, value in [('Class_SHA256', '0' * 64), ('lookup_module', 7), ('lookup_loader', 0)]:
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, 'matching application'):
                old, self.members[key] = self.members[key], value
                self.collect()
            self.members[key] = old

    def test_reordered_truncated_or_extra_holders(self):
        for ids in [[4, 3, 1, 2, 5], [4, 2, 1, 3], [4, 2, 1, 3, 5, 3], [4, 2, 1, 3, 0]]:
            self.members['captured_interface_holders'] = ids
            with self.subTest(ids=ids), self.assertRaisesRegex(ValueError, 'holder'):
                self.collect()

    def bind(self, *, first=2, ids='1,1,2,1,3', aliases='0,1,2,3,4', bound='0,0,0,0,0',
             types=(1, 2, 3, 4)):
        jcls = 'boom_java_class_records LABEL BYTE\n' + ' J\n' * 15
        mhrm = 'mhmm_classes LABEL BYTE\n'
        for start, count in [(0, 0), (0, 0), (0, 1), (1, 1), (first, 3)]:
            mhrm += f' DWORD 0,0,0,0,0,0,{start},{count}\n M\n M\n M\n'
        mhrm += f'mhmm_interface_holders LABEL DWORD\n DWORD {ids}\nmhmm_class_method_ranges LABEL DWORD\n'
        access = (f'provider_access_domain_aliases LABEL DWORD\n DWORD {aliases}\n.code\n'
                  f'boom_provider_access_domain_bound LABEL DWORD\n DWORD {bound}\n.data?\n')
        return M.bind(self.collect(), jcls, mhrm, access, (dict(id=i) for i in types))

    def test_member_bindings(self):
        result = self.bind()
        self.assertEqual(result[-1]['binding']['holders'], [2, 1, 3])
        self.assertEqual([r['binding']['alias'] for r in result], [1, 2, 3, 4])

    def test_wrong_span_or_ancestor_order(self):
        for args in [dict(first=3), dict(ids='1,1,3,1,2')]:
            with self.subTest(args=args), self.assertRaisesRegex(ValueError, 'span'):
                self.bind(**args)

    def test_alias_or_prebound_access(self):
        for args in [dict(aliases='0,1,1,3,4'), dict(bound='0,1,0,0,0')]:
            with self.subTest(args=args), self.assertRaisesRegex(ValueError, 'access domain'):
                self.bind(**args)

    def test_missing_or_duplicate_types(self):
        for ids in [(1, 2, 3), (1, 2, 3, 4, 1)]:
            with self.subTest(ids=ids), self.assertRaisesRegex(ValueError, 'type row'):
                self.bind(types=ids)


if __name__ == '__main__':
    unittest.main()
