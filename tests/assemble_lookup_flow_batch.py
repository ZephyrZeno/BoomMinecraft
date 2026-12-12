"""Offline checks for the translation-to-assembly boundary."""
from pathlib import Path
from types import SimpleNamespace
import copy
import importlib.util
import unittest


path = Path(__file__).resolve().parents[1]/'scripts/assemble-lookup-flow-batch.py'
spec = importlib.util.spec_from_file_location('assemble_flow_tests', path)
A = importlib.util.module_from_spec(spec)
spec.loader.exec_module(A)


def fixture(index, first):
    assigned, emitted = [], []
    for ordinal, name in enumerate(('invoke', '<clinit>')):
        data = dict(ordinal=ordinal, name=name, descriptor='()V', access=8,
                    code_length=1, code_sha256=str(ordinal)*64)
        assigned.append(dict(data, id=first+ordinal, class_id=50+index))
        emitted.append(dict(data, method_uid=first+ordinal))
    slot = dict(local_slot=index, definition=dict(runtime_type_id=50+index, methods=[first, first+1]),
                methods=emitted)
    return slot, dict(type_id=50+index, methods=assigned)


class AssemblyTests(unittest.TestCase):
    def test_entry_body_pairs_for_each_slot(self):
        slots, assigned = zip(fixture(0, 100), fixture(1, 110))
        self.assertEqual(A.entry_points(slots, assigned),
                         [f'boom_m{i}{suffix}' for i in (100, 101, 110, 111) for suffix in ('', '_body')])

    def test_different_bytecode_with_same_signature_and_length(self):
        slot, assigned = fixture(0, 10)
        slot['methods'][0]['code_sha256'] = 'f'*64
        with self.assertRaises(ValueError):
            A.entry_points([slot], [assigned])

    def test_changed_slot_order_or_ownership(self):
        slots, assigned = zip(fixture(0, 10), fixture(1, 20))
        for data in (slots[::-1], slots[:1], slots[:1]*2):
            with self.assertRaises(ValueError):
                A.entry_points(data, assigned)
        slots[1]['methods'][0]['method_uid'] = slots[1]['definition']['methods'][0] = 30
        with self.assertRaises(ValueError):
            A.entry_points(slots, assigned)

    def test_duplicate_exports(self):
        slots, assigned = zip(fixture(0, 1), fixture(1, 2))
        with self.assertRaises(ValueError):
            A.entry_points(slots, assigned)

    def test_local_labels_and_argument_data_are_not_procedures(self):
        text = ('boom_m10 PROC FRAME\n    lea rcx, boom_class50\n    call boom_init\n'
                '    jmp boom_ready\nboom_ready:\n    jmp boom_m10_body\nboom_m10 ENDP\n'
                'boom_m10_body PROC FRAME\n    jmp boom_exit\nboom_m10_body ENDP\n')
        body, imports = A.code_unit([text], ['boom_m10', 'boom_m10_body'])
        self.assertEqual(imports, ['boom_class50', 'boom_exit', 'boom_init'])
        self.assertIn('EXTERN boom_class50:BYTE\n', body)
        self.assertIn('EXTERN boom_init:PROC\n', body)
        self.assertIn('EXTERN boom_exit:PROC\n', body)
        self.assertIn('PUBLIC boom_m10\nPUBLIC boom_m10_body\n.code\n'+text, body)

    def test_missing_reordered_or_incomplete_procedures(self):
        code = 'boom_m5 PROC FRAME\nboom_m5 ENDP\n'
        other = code.replace('m5', 'm6')
        for parts in ([code], [other, code], [code, other[:-6]], [code, code]):
            with self.assertRaises(ValueError):
                A.code_unit(parts, ['boom_m5', 'boom_m6'])

    def test_same_family_still_needs_each_original_group(self):
        source = [dict(family='typed', ordinal=i, template=12+i) for i in range(2)]
        batch = dict(verified=True, actual_parent=1, namespace=2, groups=source)
        emission = dict(batch=3, verified=True, actual_parent=1, namespace=2,
                        all_original_Code_CP_PC_preserved=True,
                        groups=[dict(group=copy.deepcopy(g), family='typed') for g in source])
        check = lambda **kw: A.check_batch(dict(actual_parent_ref=1), batch, dict(emission, **kw), 3)
        check()
        for change in (dict(batch=4), dict(actual_parent=4), dict(namespace=4),
                       dict(groups=emission['groups'][::-1]), dict(groups=emission['groups'][:1])):
            with self.assertRaises(ValueError):
                check(**change)
        emission['groups'][1]['group']['template'] = 12
        with self.assertRaises(ValueError):
            check()

    def test_same_file_cannot_count_as_two_assembler_runs(self):
        io = SimpleNamespace(checked=lambda ref: path)
        source = dict(digest={'sha256': 'a'*64})
        unit = dict(role='test', complete_COFF_equal=True, assembly=source,
                    canonical_assembly=source, object={}, canonical_object={})
        with self.assertRaisesRegex(ValueError, 'Independent object'):
            A.check_unit(io, unit, 'test', source)
        unit['canonical_assembly'] = dict(digest={'sha256': 'b'*64})
        with self.assertRaisesRegex(ValueError, 'exact projected source'):
            A.check_unit(io, unit, 'test', source)


if __name__ == '__main__':
    unittest.main()
