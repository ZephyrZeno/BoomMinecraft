"""The SAM belongs to the generated type, while equals belongs to Object."""
import importlib.util
from pathlib import Path
import unittest


spec = importlib.util.spec_from_file_location(
    'comparator_dispatch', Path(__file__).resolve().parents[1] / 'scripts' / 'normal-lambda-inherited-dispatch-source.py')
M = importlib.util.module_from_spec(spec)
spec.loader.exec_module(M)


class Tables:
    def __init__(self):
        self.imports = set()
        self.text = ''.join(
            f'boom_batch_vtable{tid} DWORD 056445350h,1,1,0\n'
            f' QWORD OFFSET boom_batch_vrows{tid},0\n DWORD 0,0\nboom_batch_vrows{tid} LABEL BYTE\n'
            f' DWORD 3,0\n QWORD OFFSET boom_m{tid + 100}\n' for tid in (1, 2))

    def replace(self, before, after, reason):
        assert self.text.count(before) == 1
        self.text = self.text.replace(before, after)

    def externs(self, imports):
        self.imports.update(imports)


class ComparatorDispatchTests(unittest.TestCase):
    def setUp(self):
        comparator = 'java/util/Comparator'
        compare = '(Ljava/lang/Object;Ljava/lang/Object;)I'
        equals = '(Ljava/lang/Object;)Z'
        self.resolver = r = M.Resolution.__new__(M.Resolution)
        r.proof, r.cases = {}, []
        r.types = {1: dict(kind=1, ancestors=[]), 2: dict(kind=2, ancestors=[1])}
        r.methods = {}
        self.members = {}
        for key, uid, owner, cid, access, digest in (
                ('equals', 20, comparator, 2, 0x401, 'c'), ('inherited', 10, 'java/lang/Object', 1, 1, 'o')):
            origin = dict(loader='bootstrap', source_id='jdk:java.base',
                          binary_name=owner.replace('/', '.'), sha256=digest)
            code = None if access & 0x400 else 'body'
            r.methods[uid] = dict(UID=uid, holder=cid, access=access, name='equals', descriptor=equals,
                                  original_Class_origin=origin, Code_SHA256=code, annotations=[])
            self.members[key] = dict(method=uid, class_id=cid, loader='bootstrap', source_id='jdk:java.base',
                                     class_sha256=digest, owner=owner, name='equals', descriptor=equals,
                                     access=access, code_sha256=code)
        r.selection = dict(selected_methods={'10': dict(class_id=1, name='equals', descriptor=equals,
                                                       code_sha256='body', source_sha256='o')})
        self.declarations = dict(r.methods)
        self.declarations[21] = dict(UID=21, name='compare', descriptor=compare, access=0x401, holder=2)
        plan = dict(interface=dict(name=comparator, class_id=2, source_sha256='c'), host=dict(class_id=7),
                    constant=8, sam_name='compare', sam_descriptor=compare, comparator_declarations=self.members)
        self.record = dict(type_id=4, type=dict(ancestors=[1, 2]), contract=plan,
                           object_constructor=dict(class_id=1, class_sha256='o'),
                           methods=[{}, {}, dict(name='compare', descriptor=compare, id=30)])

    def project(self):
        edit = Tables()
        tables = [dict(id=1, resolved_method=20), dict(id=2, resolved_method=21)]
        M.append_dispatch_rows(edit, [self.record], self.declarations, tables,
                               self.resolver.proof, self.resolver)
        return edit

    def test_only_compare_uses_generated_method(self):
        edit = self.project()
        self.assertEqual(edit.imports, {'boom_m10', 'boom_m30'})
        self.assertIn(' QWORD OFFSET boom_m101\n DWORD 4,0\n QWORD OFFSET boom_m10\n', edit.text)
        self.assertIn(' QWORD OFFSET boom_m102\n DWORD 4,0\n QWORD OFFSET boom_m30\n', edit.text)
        case, = self.resolver.cases
        self.assertEqual((case['resolved_UID'], case['selected_target']['UID']), (20, 10))
        self.assertTrue(M.INDEX_INVERSE['whole_original_function_inverse'])

    def test_abstract_declaration_without_proof_is_rejected(self):
        del self.record['contract']['comparator_declarations']
        with self.assertRaises(ValueError):
            self.project()

    def test_object_must_be_selected(self):
        self.resolver.selection['selected_methods'].clear()
        with self.assertRaises(ValueError):
            self.project()

    def test_changed_identity_is_rejected(self):
        for key, field, value in [('equals', 'method', 21), ('inherited', 'class_id', 2),
                                  ('inherited', 'code_sha256', 'other'), ('equals', 'access', 1)]:
            member = self.members[key]
            old = member[field]
            member[field] = value
            with self.subTest(key=key, field=field), self.assertRaises(ValueError):
                self.project()
            member[field] = old

    def test_transformed_or_substituted_owner_is_rejected(self):
        for field, value in [('loader', 'application'), ('transformed', True), ('binary_name', 'other.Object')]:
            original = self.resolver.methods[10]
            before = original['original_Class_origin']
            original['original_Class_origin'] = dict(before, **{field: value})
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.project()
            original['original_Class_origin'] = before

    def test_object_method_cannot_be_replaced_by_a_different_signature(self):
        self.record['contract']['sam_descriptor'] = '(I)I'
        with self.assertRaises(ValueError):
            self.project()
