"""Check the initIDs generator without requiring a game distribution or a Windows linker."""
import importlib.util
from pathlib import Path
import unittest


spec = importlib.util.spec_from_file_location(
    'test_ids_assembly', Path(__file__).resolve().parents[1] / 'scripts/jna-init-ids-assembly.py')
F = importlib.util.module_from_spec(spec)
spec.loader.exec_module(F)


def sample():
    # Synthetic IDs deliberately differ from the development application's namespace.
    names = ['Pointer', 'Native', 'Structure', 'StructureByValue', 'Callback', 'AttachOptions',
             'CallbackReference', 'WString', 'NativeMapped', 'IntegerType', 'PointerType',
             'JNIEnv', '_ffi_callback', 'FromNativeConverter', 'FFITypes']
    classes = [dict(class_id=100 + i, key=n) for i, n in enumerate(names)]
    entry = dict(method=901, owner=F.J.OWNER, name='initIDs', class_id=101, descriptor='()V',
                 loader='vanilla-application', source_id=F.J.JAR, operation=2, diagnostic_row=800, access=266)
    sizes = [dict(name=n, class_id=101, index=i+20) for i, (n, _) in enumerate(F.J.SIZES)]
    pointers = [dict(name=n, class_id=114, index=i+30) for i, (n, *_) in enumerate(F.FFI)]
    methods = []
    for i in range(19):
        abstract = 5 <= i < 8
        owner = 8 if abstract else 1 if i >= 8 else 0
        methods.append(dict(owner=names[owner], class_id=100+owner, method=1000+i,
                            name='<init>' if i == 0 else 'method'+str(i),
                            descriptor='(J)V' if i == 0 else '()V',
                            access=1025 if abstract else 9 if i >= 8 else 1,
                            static=i >= 8, abstract=abstract, code_sha256=None if abstract else 'a'*64))
    fields = [dict(owner=names[i], class_id=100+i, index=i, offset=8*i, width=8,
                   name='field'+str(i) if i else 'peer', descriptor='J') for i in range(5)]
    return dict(verified=True, entry=entry, classes=classes, sizes=sizes, methods=methods,
                fields=fields, pointers=pointers, types=F.ffi_types())


class InitTables(unittest.TestCase):
    def test_declarations_and_imports(self):
        data, procs, table = F.tables(sample())
        self.assertIn('JID_POINTER_CTOR TEXTEQU <boom_m1000>', table)
        self.assertIn('JID_POINTER_LAYOUT TEXTEQU <boom_layout100>', table)
        self.assertIn('boom_trace_method901', data)
        self.assertEqual({n for n in procs if n.startswith('boom_m')},
                         {'boom_m'+str(i) for i in range(1000, 1019) if not 1005 <= i < 1008})
        self.assertIn('DWORD 1005,108,1025,0\nQWORD 0\n', table)
        self.assertEqual(len({n for n in data if n.startswith('boom_s')}), 19)

    def test_descriptor_storage_shared_but_pointer_cells_distinct(self):
        _, _, table = F.tables(sample())
        for n in (32, 33):
            self.assertIn(f'QWORD OFFSET boom_s114_{n},OFFSET jna_id_ffi_types+48\n', table)
        descriptors = table.split('jna_id_ffi_types LABEL BYTE\n')[1].split('ALIGN 8')[0]
        self.assertEqual(descriptors.count('DWORD 0\nQWORD 0\n'), 12)
        self.assertEqual(descriptors.count('QWORD 8\nWORD 8,3\n'), 1)
        self.assertEqual(descriptors.count('QWORD 8\nWORD 8,14\n'), 1)

    def test_reference_must_match_field_order_and_storage(self):
        for key, i, attr, value in (
                ('types', 3, 'storage', 3), ('types', 0, 'size', 0),
                ('types', 5, 'null_elements', False), ('types', 12, 'kind', 13),
                ('pointers', 3, 'index', 32), ('pointers', 1, 'class_id', 101),
                ('sizes', 4, 'index', 20), ('sizes', 0, 'name', 'SIZE_T_SIZE'),
                ('fields', 0, 'width', 4), ('fields', 0, 'offset', -1),
                ('methods', 5, 'code_sha256', 'b'*64), ('methods', 0, 'descriptor', '(I)V'),
                ('methods', 9, 'access', 1), ('methods', 12, 'method', 1011)):
            proof = sample()
            proof[key][i][attr] = value
            with self.subTest(key=key, index=i, attr=attr), self.assertRaises(ValueError):
                F.tables(proof)

    def test_native_identity_and_owner_order(self):
        for key, value in [('access', 264), ('source_id', 'other.jar'), ('operation', 1),
                           ('loader', 'bootstrap'), ('descriptor', '(I)V'), ('name', 'sizeof')]:
            proof = sample()
            proof['entry'][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                F.tables(proof)
        proof = sample()
        proof['classes'][:2] = reversed(proof['classes'][:2])
        with self.assertRaises(ValueError):
            F.tables(proof)

    def test_original_static_cell(self):
        f = dict(name='ffi_type_float', descriptor=F.I.POINTER, index=8, reference=True,
                 declared_storage_bytes=8, access=10, initial_bits=0)
        state = dict(class_id=44, fields=[f])

        def cell():
            return F.static_field(state, 8, 'ffi_type_float', F.I.POINTER, True)
        self.assertEqual(cell(), dict(class_id=44, index=8, name='ffi_type_float'))
        for key, value in [('index', 9), ('descriptor', 'J'), ('reference', False),
                           ('declared_storage_bytes', 4), ('initial_bits', 1), ('access', 2)]:
            state['fields'] = [dict(f, **{key: value})]
            with self.subTest(key=key), self.assertRaises(ValueError):
                cell()
        state['fields'] = [f, dict(f, index=9)]
        with self.assertRaises(ValueError):
            cell()

    def test_replace_only_observed_diagnostic(self):
        selection = dict(selected_runtime_provider_natives={'900': {}}, selected_methods={},
                         unprovided_diagnostic_symbols=['boom_m901', 'boom_m902'])
        retirement = dict(retired=[dict(symbol='boom_m901', row=800)])
        result = F.install(selection, sample(), 'origin', retirement)
        self.assertEqual(result['unprovided_diagnostic_symbols'], ['boom_m902'])
        self.assertEqual(result['selected_runtime_provider_natives']['901']['qualified_Source'], 'origin')
        self.assertEqual(set(selection['selected_runtime_provider_natives']), {'900'})
        with self.assertRaises(ValueError):
            F.install(result, sample(), 'origin', retirement)
        for symbol, row in [('boom_m902', 800), ('boom_m901', 799)]:
            with self.assertRaises(ValueError):
                F.install(selection, sample(), 'origin', dict(retired=[dict(symbol=symbol, row=row)]))


if __name__ == '__main__':
    unittest.main()
