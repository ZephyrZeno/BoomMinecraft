"""Source replay and exact PROC deltas for fulfilled diagnostic entries."""
import importlib.util
from pathlib import Path
import unittest


path = Path(__file__).resolve().parents[1] / 'scripts/original-stop-retirement-checks.py'
spec = importlib.util.spec_from_file_location('original_stop_checks', path)
M = importlib.util.module_from_spec(spec)
spec.loader.exec_module(M)


def ordinary(name, row):
    return (f'PUBLIC {name}\n{name} PROC\n lea rdx,boom_diagnostic_row{row}\n'
            f' lea r8,boom_diagnostic_pool\n jmp boom_diagnostic_stop_context\n{name} ENDP\n')


class LinkedBanks(unittest.TestCase):
    def setUp(self):
        self.objects = [dict(path='methods.obj'), dict(path='constructors.obj'), dict(path='code.obj')]
        self.build = dict(verified=True, EXE='image', objects=self.objects,
                          changed_units=[dict(role=M.ORDINARY_BANK, object=self.objects[0])])
        self.pe = dict(verified=True, complete_named_relocation_closure=True,
                       actual_build='build', EXE='image', linked_object_count=3, records=[])
        self.records = {}
        for role, obj in zip((M.ORDINARY_BANK, M.CTOR_BANK), self.objects):
            self.pe['records'].append(dict(path=role + '.json'))
            self.records[role] = dict(verified=True, EXE='image', object=obj, materialization=dict(
                role=role, verified=True,
                all_source_bound_COFF_sections_bytes_relocations_initial_BSS_and_unwind_materialized=True))

    def read(self, ref):
        return self.build if ref == 'build' else self.records[Path(ref['path']).stem]

    def banks(self):
        return M.linked_banks('build', self.pe, read=self.read)

    def test_unchanged_constructor_bank_is_not_a_provider(self):
        self.assertEqual(self.banks(), {'methods.obj': M.ORDINARY_BANK, 'constructors.obj': M.CTOR_BANK})

    def test_no_diagnostic_objects_replaced(self):
        self.build['changed_units'] = [dict(role='code', object=self.objects[2])]
        self.assertEqual(len(self.banks()), 2)

    def test_previous_image_record(self):
        self.records[M.CTOR_BANK]['EXE'] = 'parent'
        self.assertRaises(ValueError, self.banks)

    def test_unverified_materialization(self):
        self.records[M.ORDINARY_BANK]['materialization']['verified'] = False
        self.assertRaises(ValueError, self.banks)

    def test_wrong_build(self):
        self.pe['actual_build'] = 'older'
        self.assertRaises(ValueError, self.banks)

    def test_missing_bank(self):
        self.pe['records'].pop()
        self.assertRaises(ValueError, self.banks)

    def test_duplicate_bank(self):
        self.pe['records'].append(self.pe['records'][0])
        self.assertRaises(ValueError, self.banks)

    def test_both_roles_cannot_share_an_object(self):
        self.records[M.CTOR_BANK]['object'] = self.objects[0]
        self.assertRaises(ValueError, self.banks)

    def test_mismatched_role(self):
        self.records[M.CTOR_BANK]['materialization']['role'] = M.ORDINARY_BANK
        self.assertRaises(ValueError, self.banks)

    def test_stale_object(self):
        self.records[M.CTOR_BANK]['object'] = dict(path='old.obj')
        self.assertRaises(ValueError, self.banks)

    def test_changed_unit_disagrees(self):
        self.build['changed_units'][0]['object'] = self.objects[2]
        self.assertRaises(ValueError, self.banks)

    def test_alias_of_diagnostic_object(self):
        self.objects[2]['path'] = 'Methods.OBJ'
        self.assertRaises(ValueError, self.banks)


class Retirement(unittest.TestCase):
    def setUp(self):
        self.names = ['boom_m12', 'boom_m13', 'boom_m14']
        self.rows = [dict(symbol='boom_m' + str(i), UID=i, Java_implementation_supplied=False)
                     for i in (12, 13)]
        self.model = dict(verified=True, diagnostic_only=True, provided_Java_methods=0, rows=self.rows)
        old = ('option casemap:none\n' + M.CTOR.HELPER.read_text('utf8') + '\n' +
               ''.join(map(M.CTOR.stub, self.rows)) + 'END\n')
        new, proof = M.CTOR.retire(old, self.model, self.names[:1])
        self.ctors = dict(role=M.CTOR_BANK, before=old, after=new, proof=proof, parent_model=self.model,
                          remaining_rows=self.rows[1:], code_exports=['boom_m12', 'boom_m14'])
        self.first, self.second = ordinary('boom_m12', 2), ordinary('boom_m13', 3)
        old = self.first + self.second + 'END\n'
        new, proof = M.ORDINARY.retire(old, self.names[:1], factories=set(), allowed_missing=set())
        self.normal = dict(role=M.ORDINARY_BANK, before=old, after=new, proof=proof, code_exports=['boom_m12'])
        self.previous = dict(boom_m12=self.first, boom_m13=self.second)
        self.current = dict(boom_m13=self.second)

    def test_missing_constructor_placeholder_is_not_a_removal(self):
        self.assertEqual(M.qualify(**self.ctors)['removed'], ['boom_m12'])

    def test_exact_ordinary_delta(self):
        self.assertEqual(self.procedures(), {'boom_m12'})

    def test_unordered_exports_match_linker_replay(self):
        before = self.second + self.first + 'END\n'
        ordered = self.names[:2]
        expected = M.ORDINARY.retire(before, ordered, factories=set(), allowed_missing=set())
        for symbols in (set(ordered), frozenset(ordered)):
            after, proof = M.ORDINARY.retire(before, symbols, factories=set(), allowed_missing=set())
            self.assertEqual((after, proof), expected)
            result = M.qualify(M.ORDINARY_BANK, before, after, proof, symbols)
            self.assertEqual(result['removed'], ordered)

    def test_unordered_absent_factories_have_stable_order(self):
        missing = ['boom_batch_call_1_2_186', 'boom_batch_call_1_3_186']
        _, proof = M.ORDINARY.retire(self.first, {*missing, 'boom_m12'},
                                     factories=set(missing), allowed_missing=set(missing))
        self.assertEqual(proof['not_in_parent'], missing)

    def test_explicit_order_is_preserved_and_duplicates_are_rejected(self):
        names = self.names[1::-1]
        before = self.first + self.second
        _, proof = M.ORDINARY.retire(before, names, factories=set(), allowed_missing=set())
        self.assertEqual([r['symbol'] for r in proof['retired']], names)
        with self.assertRaises(ValueError):
            M.ORDINARY.retire(before, names + names, factories=set(), allowed_missing=set())

    def test_no_proof_by_inverse_alone(self):
        for case in (self.ctors, self.normal):
            proof = dict(case['proof'], retired=[])
            with self.assertRaises(ValueError):
                M.qualify(**dict(case, proof=proof))

    def test_changed_retained_source(self):
        for case in (self.ctors, self.normal):
            with self.assertRaises(ValueError):
                M.qualify(**dict(case, after=case['after'].replace('boom_m13', 'boom_m15')))

    def test_stale_constructor_model(self):
        with self.assertRaises(ValueError):
            M.qualify(**dict(self.ctors, remaining_rows=[]))

    def test_inconsistent_exports(self):
        for case in (self.ctors, self.normal):
            for exports in ([], ['boom_m14'], ['boom_m12_body'], self.names, ['boom_m12'] * 2):
                with self.subTest(role=case['role'], exports=exports), self.assertRaises(ValueError):
                    M.qualify(**dict(case, code_exports=exports))

    def procedures(self, **changes):
        data = {key: self.normal[key] for key in ('role', 'before', 'after')}
        data.update(previous=self.previous, current=self.current)
        return M.verify_procedures(M.qualify(**self.normal), **dict(data, **changes))

    def test_wrong_assembler_inputs(self):
        for change in (dict(role=M.CTOR_BANK), dict(before=''), dict(after='')):
            with self.assertRaises(ValueError):
                self.procedures(**change)

    def test_other_procedure_changes(self):
        for current in ({}, self.previous, dict(boom_m13='modified'), dict(self.current, boom_m15='extra')):
            with self.assertRaises(ValueError):
                self.procedures(current=current)


if __name__ == '__main__':
    unittest.main()
