"""Regression tests for a serializable comparator Class and its Win64 lowering."""
import copy
import importlib.util
import io
import json
from pathlib import Path
from types import SimpleNamespace
import unittest
import zipfile


def load(name):
    path = Path(__file__).resolve().parents[1] / 'scripts' / (name + '.py')
    spec = importlib.util.spec_from_file_location('test_' + name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


A = load('serializable-comparator-assembly')
S, K = A.S, A.S.K
R = load('serializable-comparator-runtime')


def contract():
    impl = dict(owner=K.OWNER, descriptor=K.IMPL, reference_kind=6, interface=True,
                name='lambda$comparing$77a9974f$1')
    return dict(rule=S.RULE, host=dict(name=K.OWNER, class_id=6353),
                interface=dict(name=K.OWNER, class_id=6353), marker_interface=dict(name=S.SERIAL, class_id=4434),
                bootstrap=copy.deepcopy(K.ALT), bootstrap_flags=5, bridges=[], captures=[K.FUNCTION],
                factory_descriptor=K.FACTORY, sam_name='compare', sam_descriptor=K.SAM,
                instantiated_descriptor=K.SAM, sam_result='I', implementation_result='I',
                instantiated_result='I', sam_arguments=[K.OBJECT] * 2, instantiated_arguments=[K.OBJECT] * 2,
                implementation_arguments=[K.FUNCTION, K.OBJECT, K.OBJECT], implementation=impl,
                generated_name=K.OWNER + S.C.MARKER + '003d', constant=61, binding_label='boom_batch_call_6353_61_186')


def integer_contract():
    p = contract()
    p.update(captures=[K.TO_INT], factory_descriptor=K.INT_FACTORY,
             implementation_arguments=[K.TO_INT, K.OBJECT, K.OBJECT])
    p['implementation'].update(name='lambda$comparingInt$xyz$1', descriptor=K.INT_IMPL)
    return p


class GeneratedComparator(unittest.TestCase):
    def setUp(self):
        self.plan = contract()
        self.blob = S.generated_class(self.plan)

    def test_classfile(self):
        ops = S.verify(self.blob, self.plan)
        raw = S.C.I.Source(self.blob)
        self.assertEqual(raw.interfaces, ['java/util/Comparator', 'java/io/Serializable'])
        self.assertEqual([(m['name'], m['access']) for m in raw.methods],
                         [('<init>', 0x1002), ('$capture', 0x1009), ('compare', 0x1011), ('writeReplace', 0x1012)])
        self.assertEqual([o['pc'] for o in ops[2]], [0, 1, 4, 6, 8, 11])
        self.assertEqual([o['opcode'] for o in ops[3]][-3:], [83, 183, 176])
        self.assertEqual(self.blob, S.generated_class(copy.deepcopy(self.plan)))

    def test_integer_extractor_survives_generation_and_serialization(self):
        p = integer_contract()
        blob = S.generated_class(p)
        raw = S.C.I.Source(blob)
        ops = S.verify(blob, p)
        self.assertEqual(raw.fields[0]['descriptor'], K.TO_INT)
        self.assertEqual([m['descriptor'] for m in raw.methods],
                         ['(' + K.TO_INT + ')V', K.INT_FACTORY, K.SAM, S.REPLACE])
        self.assertEqual(raw.member(ops[2][4]['operand']['Constant'])['descriptor'], K.INT_IMPL)
        self.assertEqual(S.serialized_strings(p)[5], K.INT_IMPL)
        self.assertRaises(ValueError, S.verify, self.blob, p)
        self.assertRaises(ValueError, S.verify, blob, self.plan)

    def test_crossed_extractor_descriptors_are_rejected(self):
        p = integer_contract()
        for k in ('implementation', 'implementation_arguments', 'captures', 'factory_descriptor'):
            with self.subTest(k=k), self.assertRaises(ValueError):
                S.generated_class(dict(p, **{k: self.plan[k]}))

    def test_alternate_bootstraps_are_rejected(self):
        for k, v in [('bootstrap_flags', 1), ('bootstrap_flags', 7), ('bridges', [K.SAM]),
                     ('marker_interface', dict(name='java/lang/Cloneable')), ('sam_result', 'Z'),
                     ('constant', 62), ('captures', []), ('implementation_arguments', [K.OBJECT] * 2),
                     ('binding_label', 'boom_batch_call_6353_62_186'), ('instantiated_descriptor', K.IMPL)]:
            with self.subTest(k=k, v=v), self.assertRaises(ValueError):
                S.generated_class(dict(self.plan, **{k: v}))

    def test_static_interface_handle_required(self):
        for key, value in [('owner', 'Other'), ('name', 'ordinaryMethod'), ('reference_kind', 5),
                           ('interface', False), ('descriptor', K.SAM)]:
            with self.subTest(key=key), self.assertRaises(ValueError):
                S.generated_class(dict(self.plan, implementation=dict(self.plan['implementation'], **{key: value})))

    def test_reject_modified_method_handle_payload_or_forwarding(self):
        for before, after in [(b'\x10\x06\x13', b'\x10\x05\x13'),
                              (b'\x19\x01\x19\x02', b'\x19\x02\x19\x01'),
                              (b'writeReplace', b'writXReplace'), (b'\x53\xb7', b'\x54\xb7')]:
            self.assertEqual(self.blob.count(before), 1)
            with self.subTest(before=before), self.assertRaises(ValueError):
                S.verify(self.blob.replace(before, after), self.plan)

    def strings(self):
        rows = []
        for value in dict.fromkeys(S.serialized_strings(self.plan)):
            chars = list(map(ord, value))
            rows.append(dict(id=len(rows), utf16=chars, java_hash=A.L.java_hash(chars)))
        return rows

    def resolve(self, rows):
        index = io.BytesIO()
        with zipfile.ZipFile(index, 'w') as z:
            z.writestr('canonical.jsonl', ''.join(json.dumps(row) + '\n' for row in rows))
        return A.literals(self.plan, dict(abi=1, entry_page_size=256, compact_strings=True,
                                         canonical_strings=5, root_cells=10), index)

    def test_serialized_lambda_interns_repeated_owner_and_descriptor(self):
        self.assertEqual(self.resolve(self.strings()), [0, 1, 2, 0, 3, 4, 2])

    def test_reject_string_pool_corruption(self):
        r = self.strings()
        for damaged in [r[1:], r + [r[0]], [dict(r[0], java_hash=0), *r[1:]],
                        [dict(r[0], id=1), *r[1:]], [dict(r[0], id=5), *r[1:]]]:
            with self.assertRaises(ValueError):
                self.resolve(damaged)

    def test_clone_is_typed_and_keeps_actual_site(self):
        item = dict(label='boom_batch_call_4986_47_182', array_type=58257, caller_class=4986,
                    constant=47, opcode=182, descriptor=S.REPLACE)
        code = A.render_clone(item)
        self.assertIn('lea r9,boom_t58257\n jmp boom_array_clone', code)
        for k, v in [('array_type', True), ('caller_class', 0), ('constant', 48), ('opcode', 185),
                     ('descriptor', '()V'), ('label', 'boom_batch_call_4986_47_185')]:
            with self.subTest(k=k), self.assertRaises(ValueError):
                A.render_clone(dict(item, **{k: v}))


class Dispatch(unittest.TestCase):
    def setUp(self):
        plan = contract()
        plan['object_equals'] = dict(method=42389, code_sha256='body')
        methods = [dict(id=100 + n, class_id=8000, name=name, descriptor=desc, access=flags)
                   for n, (flags, name, desc) in enumerate(S.METHODS)]
        self.g = dict(type_id=8000, methods=methods, contract=plan, object_constructor=dict(class_id=4591),
                      type=dict(ancestors=[4434, 4591, 6353]))
        r = self.r = R.Resolution.__new__(R.Resolution)
        r.types = {4591: dict(kind=1, name='java/lang/Object', ancestors=[])}
        r.raw = {}
        for key in ('interface', 'marker_interface'):
            ident = plan[key]['class_id']
            plan[key]['source_sha256'] = str(ident)
            r.raw[ident] = SimpleNamespace(name=plan[key]['name'], methods=[], access=0x601, interfaces=[])
            r.types[ident] = dict(id=ident, name=plan[key]['name'], kind=2, ancestors=[4591],
                                  source_sha256=str(ident), defining_loader='bootstrap')
        r.proof = {}
        r.cases = []
        r.selection = dict(selected_methods={})
        self.decls = {
            1: dict(UID=1, holder=6353, access=0x401, name='compare', descriptor=K.SAM),
            2: dict(UID=2, holder=6353, access=0x401, name='equals', descriptor='(Ljava/lang/Object;)Z'),
            42389: dict(UID=42389, holder=4591, access=1, name='equals', descriptor='(Ljava/lang/Object;)Z')}
        r.methods = {k: dict(row, annotations=[], Code_SHA256='body' if k == 42389 else None)
                     for k, row in self.decls.items()}

    def dispatch(self, *uids):
        tables = [dict(id=n, resolved_method=uid) for n, uid in enumerate(uids)]
        text = ''.join(f'boom_batch_vtable{n} DWORD 056445350h,1,1,0\n'
                       f' QWORD OFFSET boom_batch_vrows{n},0\n DWORD 1,0\nboom_batch_vrows{n} LABEL BYTE\n'
                       ' DWORD 50,0\n QWORD OFFSET boom_m123\n' for n in range(len(uids)))
        edit = SimpleNamespace(text=text, imports=set())
        edit.externs = edit.imports.update

        def replace(before, after, label):
            self.assertEqual(edit.text.count(before), 1, label)
            edit.text = edit.text.replace(before, after, 1)
        edit.replace = replace
        R.append_dispatch_rows(edit, [self.g], self.decls, tables, self.r.proof, self.r)
        return edit

    def test_compare_and_object_equals_have_separate_entries(self):
        result = self.dispatch(1, 2, 42389)
        self.assertEqual(result.imports, {'boom_m102', 'boom_m42389'})
        self.assertEqual(result.text.count(' DWORD 50,0\n QWORD OFFSET boom_m123\n'), 3)
        self.assertEqual(result.text.count(' DWORD 8000,0\n QWORD OFFSET boom_m42389\n'), 2)
        self.assertEqual(result.text.count(' DWORD 8000,0\n QWORD OFFSET boom_m102\n'), 1)
        self.assertEqual(len(self.r.cases), 2)

    def test_no_table_for_compare(self):
        with self.assertRaises(ValueError):
            self.dispatch(2, 42389)

    def test_unknown_or_missing_ancestor(self):
        for ids in [[4591, 6353], [4434, 4591, 6353, 7089]]:
            self.g['type']['ancestors'] = ids
            with self.assertRaises(ValueError):
                self.dispatch(1)

    def test_marker_method_or_parent_rejected(self):
        marker = self.r.raw[4434]
        for key in ['methods', 'interfaces']:
            setattr(marker, key, ['unexpected'])
            with self.assertRaises(ValueError):
                self.dispatch(1)
            setattr(marker, key, [])

    def test_alternate_loader_or_digest_rejected(self):
        for key in ['defining_loader', 'source_sha256']:
            marker = self.r.types[4434]
            original = marker[key]
            marker[key] = 'changed'
            with self.assertRaises(ValueError):
                self.dispatch(1)
            marker[key] = original

    def test_private_write_replace_slot_is_required(self):
        for key, value in [('id', 102), ('class_id', 8001), ('access', 0x1011), ('descriptor', '()V')]:
            bad = copy.deepcopy(self.g)
            bad['methods'][-1][key] = value
            with self.assertRaises(ValueError):
                R.verify_methods(bad, 100)

    def test_original_equals_body_provenance(self):
        self.r.methods[42389]['Code_SHA256'] = 'changed'
        with self.assertRaises(ValueError):
            self.dispatch(1, 2)
        self.assertEqual(self.r.cases, [])

    def test_mismatched_object_equals_method_is_not_recorded(self):
        self.g['contract']['object_equals']['method'] = 2
        with self.assertRaises(ValueError):
            self.dispatch(1, 2)
        self.assertEqual(self.r.cases, [])


if __name__ == '__main__':
    unittest.main()
