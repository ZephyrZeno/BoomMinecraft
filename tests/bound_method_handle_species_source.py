"""Contracts for captured lookup definitions and per-receiver compact layouts."""
from pathlib import Path
from types import SimpleNamespace
import copy
import importlib.util
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('species_support', ROOT/'scripts/bound-method-handle-species-support-source.py')
API = importlib.util.module_from_spec(spec)
spec.loader.exec_module(API)
N, E = API.N, API.E


def field(name, descriptor, access=16):
    return dict(name=name, descriptor=descriptor, access=access)


class CompactTests(unittest.TestCase):
    def setUp(self):
        self.fields = [field('data', 'Ltest/Data;', 8), field('capture', E.OBJECT), field('number', 'I')]
        self.parent = N.compact_layout(4, N.instance_members(3, [
            field('original', E.OBJECT), field('count', 'B'), field('active', 'Z')]))

    def test_child_has_independent_scalar_offsets(self):
        old = copy.deepcopy(self.parent)
        layout = N.subclass_layout(5, self.fields, self.parent)
        self.assertEqual(old, self.parent)
        self.assertEqual([f['offset'] for f in old['fields']], [0, 8, 9])
        self.assertEqual((layout['payload_bytes'], layout['reference_prefix']), (22, 2))
        self.assertEqual([(f['member']['name'], f['offset']) for f in layout['fields']],
                         [('original', 0), ('capture', 8), ('number', 16), ('count', 20), ('active', 21)])

    def test_mixed_width_sort_is_stable(self):
        layout = N.subclass_layout(5, self.fields + [field('wide', 'D'), field('wide2', 'J'),
                                                   field('array', '[I'), field('real', 'F')], self.parent)
        self.assertEqual([f['member']['name'] for f in layout['fields']],
                         ['original', 'capture', 'array', 'wide', 'wide2', 'number', 'real', 'count', 'active'])
        self.assertEqual([f['offset'] for f in layout['fields']], [0, 8, 16, 24, 32, 40, 44, 48, 49])

    def test_stale_parent_and_duplicate_declarations_fail(self):
        self.parent['fields'][1]['offset'] = 0
        with self.assertRaises(ValueError):
            N.subclass_layout(5, self.fields, self.parent)
        m = N.instance_members(1, self.fields)[0]
        for bad in ([m, m], [dict(m, access=8)], [dict(m, descriptor='V')]):
            with self.assertRaises(ValueError):
                N.compact_layout(5, bad)

    def test_inherited_byte_map_keeps_prior_offsets_and_exact_inverse(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp)/'input.asm'
            path.write_text("""boom_batch_field_record81 DWORD 0464D4150h,1,2,1,0,0
 QWORD OFFSET boom_batch_field_rows81
boom_batch_field_rows81 LABEL DWORD
 DWORD 3,8
 DWORD 4,8
.code
boom_field_map81 PROC
 lea r8,boom_batch_field_record81
 lea r9,boom_runtime_type_map
 jmp boom_field_address
boom_field_map81 ENDP
END
""", encoding='utf8', newline='\n')
            ref = API.M.R.artifact(path)
            unit = dict(role='fixture', assembly=ref, object=ref)
            byte = dict(offset=20, storage_bytes=1, reference=False)
            edit = API.M.R.Edit(unit)
            self.assertEqual(API.M.extend_receiver(edit, 81, 5, byte, [(4, 8)]), 2)
            plan = edit.plan()
            self.assertTrue(plan['exact_complete_source_inverse'])
            self.assertIn(' DWORD 3,8\n DWORD 4,8\n DWORD 5,20\n.code', plan['text'])
            for typ, f, old in [(5, byte, (4, 20)), (4, byte, (4, 8)), (5, dict(byte, storage_bytes=4), (4, 8)),
                                (5, dict(byte, reference=True), (4, 8))]:
                with self.assertRaises(ValueError):
                    API.M.extend_receiver(API.M.R.Edit(unit), 81, typ, f, [old])


class SpeciesContracts(unittest.TestCase):
    def setUp(self):
        host = E.HOST
        raw = SimpleNamespace(parent=host, name=host + '$Species_LI', interfaces=[], access=0x30)
        common = dict(loader='bootstrap', module='java.base', definition_flags=4, generator_code_sha256='code')
        p = dict(**common, lookup_host_name=host, loader_generation=0, lookup_host=dict(digest=dict(sha256='host')))
        cf = dict(digest=dict(sha256='class', size=120))
        build = dict(digest=dict(sha256='build'))
        template = dict(provenance=p, input=dict(class_file=cf, capture=dict(digest=dict(sha256='capture'))),
                        parent=dict(source_seal=build))
        proof = dict(**common, schema='captured_lookup_species_v1', verified=True, runtime_admission_complete=False,
                     hidden=False, raw_class_name=raw.name, lookup_type_id=4, lookup_host_sha256='host',
                     capture_sha256='capture', class_file_sha256='class', parent_seal_sha256='build',
                     actual_observation_proof='observed')
        capture = dict(verified=True, complete_original_arguments_observed=True, captured_after_only_Context_kind_store=True,
                       captured_Context_kind=20, clean_Context_not_claimed=True, guest_code_Context_and_data_written=False,
                       request_uses_entry_Context=True, parent_build=build, classfile=cf,
                       lookup_class=dict(represented_type_id=4, loader_index=0, module_index=0, oop=10),
                       loader_argument=dict(oop=0), name=dict(oop=11, text=raw.name), protection_domain=dict(oop=0),
                       source_byte_array=dict(oop=12), definition_flags=4, initialize=0, class_data=dict(oop=0),
                       actual_observation_proof='observed', argv=[0, 10, 11, 12, 0, 120, 0, 0, 4, 0])
        self.args = template, raw, capture, proof

    def test_original_post_store_lookup(self):
        N.qualify_lookup_species(*self.args)

    def test_wrong_domain_or_capture_fails(self):
        for i, key, value in [(2, 'definition_flags', 0), (2, 'class_data', {'oop': 43}),
                              (2, 'captured_Context_kind', 0), (2, 'request_uses_entry_Context', False),
                              (2, 'guest_code_Context_and_data_written', True), (3, 'lookup_type_id', 5),
                              (3, 'runtime_admission_complete', True), (3, 'hidden', True), (3, 'module', 'other'),
                              (3, 'actual_observation_proof', 'elsewhere'), (3, 'parent_seal_sha256', 'old')]:
            args = copy.deepcopy(self.args)
            args[i][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                N.qualify_lookup_species(*args)

    def test_argument_vector_changes_are_rejected(self):
        for i in range(10):
            args = copy.deepcopy(self.args)
            args[2]['argv'][i] ^= 1
            with self.subTest(index=i), self.assertRaises(ValueError):
                N.qualify_lookup_species(*args)

    def test_basic_vector_includes_carriers_but_no_receiver(self):
        canonical = dict(Object=100, I=2, F=3, J=4, D=5)
        self.assertEqual(E.basic_types('(' + E.OBJECT + 'IJFD)' + E.OBJECT, canonical), [100, 2, 4, 3, 5])
        self.assertEqual(len(E.basic_types('(' + 'I' * 31 + ')' + E.OBJECT, canonical)), 31)
        for desc in ['(I)I', '(I)V', '(B)' + E.OBJECT, '([I)' + E.OBJECT, '(Ljava/lang/String;)' + E.OBJECT,
                     '(' + 'I' * 32 + ')' + E.OBJECT]:
            with self.subTest(descriptor=desc), self.assertRaises(ValueError):
                E.basic_types(desc, canonical)


if __name__ == '__main__':
    unittest.main()
