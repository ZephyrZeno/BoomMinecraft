"""Small source-bound static-directory guard fixtures, not runtime evidence."""
import copy
import importlib.util
from pathlib import Path
import unittest

ROOT=next(p for p in Path(__file__).resolve().parents if (p/'Cargo.toml').is_file())
API_PATH=Path(__file__).resolve().parents[1]/'scripts/unsafe-static-memory-source.py'
spec=importlib.util.spec_from_file_location('static_Unsafe_source_fixture',API_PATH)
API=importlib.util.module_from_spec(spec);spec.loader.exec_module(API)


def fixture():
    return [dict(field_id=5,holder=2,field_index=0,kind=9,width=8,reference=True,access=8,
        storage_symbol='boom_s2_0',registered_root_index=4,original_Field64_flags=3,
        original_Field64_address_function=0),
        dict(field_id=8,holder=3,field_index=1,kind=5,width=4,reference=False,access=26,
        storage_symbol='boom_s3_1',registered_root_index=None,original_Field64_flags=2,
        original_Field64_address_function=0)]


class StaticDirectorySourceTests(unittest.TestCase):
    def setUp(self):
        self.rows=fixture();self.params=dict(type_capacity=10,field_capacity=100,root_cells=5,source_sha256='ab'*32)
    def project(self):return API.project(self.rows,**self.params)
    def test_binding_retains_existing_identity_and_no_new_roots(self):
        model=self.project()
        self.assertEqual([(r['field_id'],r['holder'],r['field_index'],r['root_index']) for r in model['rows']],[(5,2,0,4),(8,3,1,0xffffffff)])
        self.assertTrue(model['original_Field64_and_cookie_unchanged']);self.assertFalse(model['new_storage_or_roots'])
    def test_original_inputs_are_not_mutated(self):
        old=copy.deepcopy(self.rows);self.project();self.assertEqual(old,self.rows)
    def test_empty_binding_directory_rejected(self):
        self.rows=[]
        with self.assertRaisesRegex(ValueError,'One or more'):self.project()
    def test_reversed_or_duplicate_FieldID_rejected(self):
        for rows in (list(reversed(self.rows)),[self.rows[0],copy.deepcopy(self.rows[0])]):
            with self.assertRaisesRegex(ValueError,'ordered/unique'):API.project(rows,**self.params)
    def test_FieldID_at_capacity_rejected(self):
        self.rows[1]['field_id']=100
        with self.assertRaisesRegex(ValueError,'identities'):self.project()
    def test_holder_at_type_capacity_rejected(self):
        self.rows[0]['holder']=10
        with self.assertRaisesRegex(ValueError,'identities'):self.project()
    def test_boolean_FieldID_is_not_numeric_identity(self):
        self.rows[0]['field_id']=True
        with self.assertRaisesRegex(ValueError,'identities'):self.project()
    def test_nonstatic_declaration_rejected(self):
        self.rows[0]['access']=1
        with self.assertRaisesRegex(ValueError,'unbound static'):self.project()
    def test_original_Field64_flags_tamper_rejected(self):
        self.rows[0]['original_Field64_flags']=1
        with self.assertRaisesRegex(ValueError,'unbound static'):self.project()
    def test_nonzero_original_instance_address_callback_rejected(self):
        self.rows[0]['original_Field64_address_function']=123
        with self.assertRaisesRegex(ValueError,'unbound static'):self.project()
    def test_reference_must_be_reference_kind_and_width(self):
        self.rows[0]['kind']=6
        with self.assertRaisesRegex(ValueError,'kind/width/reference'):self.project()
    def test_primitive_width_cannot_be_expanded(self):
        self.rows[1]['width']=8
        with self.assertRaisesRegex(ValueError,'kind/width/reference'):self.project()
    def test_all_original_primitive_Field64_widths(self):
        expected={1:1,2:1,3:2,4:2,5:4,6:8,7:4,8:8}
        for kind,width in expected.items():
            row=copy.deepcopy(self.rows[1]);row['kind']=kind;row['width']=width
            result=API.project([row],**self.params)
            self.assertEqual((result['rows'][0]['kind'],result['rows'][0]['width']),(kind,width))
    def test_reference_requires_registered_root(self):
        self.rows[0]['registered_root_index']=None
        with self.assertRaisesRegex(ValueError,'registered root'):self.project()
    def test_reference_root_boundary_rejected(self):
        self.rows[0]['registered_root_index']=5
        with self.assertRaisesRegex(ValueError,'registered root'):self.project()
    def test_scalar_must_not_claim_oop_root(self):
        self.rows[1]['registered_root_index']=0
        with self.assertRaisesRegex(ValueError,'scalar'):self.project()
    def test_storage_symbol_must_match_original_holder_and_slot(self):
        self.rows[0]['storage_symbol']='boom_s3_0'
        with self.assertRaisesRegex(ValueError,'storage identity'):self.project()
    def test_duplicate_storage_identity_rejected(self):
        self.rows[1].update(holder=2,field_index=0,storage_symbol='boom_s2_0')
        with self.assertRaisesRegex(ValueError,'storage identity duplicated'):self.project()
    def test_capacities_and_exact_source_SHA_required(self):
        for key,value in [('type_capacity',0),('field_capacity',True),('root_cells',0),('source_sha256','AB'*32),('source_sha256','abc')]:
            params=dict(self.params);params[key]=value
            with self.assertRaises(ValueError):API.project(self.rows,**params)
    def test_directory_contains_only_readonly_bindings_and_original_imports(self):
        text=API.directory_assembly(self.project())
        self.assertNotIn('.code',text);self.assertNotIn(' PROC',text);self.assertNotIn('.data?',text)
        self.assertIn('QWORD OFFSET boom_s2_0',text);self.assertIn('QWORD OFFSET boom_java_unsafe_field_page0+320',text)
        self.assertIn('QWORD OFFSET boom_s3_1',text);self.assertIn('QWORD OFFSET boom_java_unsafe_field_page0+512',text)
    def test_publication_rejects_foreign_model(self):
        with self.assertRaisesRegex(ValueError,'UFST source model'):API.directory_assembly({'schema':'different'})
    def test_typed_routes_change_only_import_and_tail_targets(self):
        original=('option casemap:none\nEXTERN old_memory:PROC\n.code\n'
                  'old_memory_wrapper PROC\n mov r9d,3\n jmp old_memory\n'
                  'old_memory_wrapper ENDP\nEND\n')
        routed=API.route_typed_memory(original,original_service='old_memory',static_service='static_memory')
        self.assertIn('old_memory_wrapper PROC\n mov r9d,3\n jmp static_memory\n',routed)
        self.assertEqual(routed.replace('EXTERN static_memory:PROC','EXTERN old_memory:PROC').replace(
            'jmp static_memory','jmp old_memory'),original)
    def test_typed_routes_reject_ambiguous_abi_or_names(self):
        source='EXTERN old_memory:PROC\n.code\n jmp old_memory\nEND\n'
        variants=[source.replace('EXTERN old_memory:PROC\n',''),
                  'EXTERN old_memory:PROC\n'+source,
                  source.replace(' jmp old_memory',' call old_memory'),
                  source+'EXTERN static_memory:PROC\n',source.replace('\n','\r\n')]
        for variant in variants:
            with self.subTest(source=variant),self.assertRaises(ValueError):
                API.route_typed_memory(variant,original_service='old_memory',static_service='static_memory')
        for target in ('old_memory','invalid service'):
            with self.subTest(target=target),self.assertRaises(ValueError):
                API.route_typed_memory(source,original_service='old_memory',static_service=target)


if __name__=='__main__':unittest.main(verbosity=2)
