"""Parsed-Class mode3 source guards, separate from native execution."""
import copy
import importlib.util
from pathlib import Path
import unittest

ROOT=Path(__file__).resolve().parents[1]


def load(name,path):
    s=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m


OLD=load('mode3_existing_source_guards',ROOT/'tests/method_handle_sigpoly_call_source.py')
API=load('mode3_source_API',ROOT/'scripts/method-handle-link-static-source.py')


def fixture(descriptor='(Ljava/lang/Object;ILjava/lang/invoke/MemberName;)Ljava/lang/Object;',**kwargs):
    value=OLD.Fixture('linkToStatic',descriptor,**kwargs)
    value.caller['id']=20;value.selected['90']['class_id']=20
    return value


def project(f,**overrides):
    args=dict(caller=f.caller,raw_class=f.raw_class,method_handle=f.method_handle,raw_handle=f.raw_handle,
        constant=f.constant,opcode=f.opcode,selected_methods=f.selected,bspc=f.bspc,sorts=bytes(f.sorts),
        ir_api=OLD.IR,frame_api=OLD.FRAME,split_descriptor=OLD.split_descriptor,
        resolve_type=lambda loader,d:f.ids[d],canonicalize=f.packet,sigpoly_api=OLD.API)
    args.update(overrides);return API.project_site(**args)


class LinkStaticSourceTests(unittest.TestCase):
    def test_original_CP3_args_2_users_no_receiver(self):
        model=project(fixture());self.assertEqual(model['user_parameter_type_IDs'],[1,8])
        self.assertEqual((model['user_argument_count'],model['raw_argument_count'],model['mode']),(2,3,3))
        self.assertFalse(model['implicit_MethodHandle_receiver'])
        self.assertFalse(model['Source_declaration_is_callable_target'])
    def test_frozen_input_dictionaries_unchanged(self):
        f=fixture();before=copy.deepcopy(f.__dict__);project(f);self.assertEqual(before,f.__dict__)
    def test_real_native_varargs_annotation_required(self):
        with self.assertRaisesRegex(ValueError,'annotation'):project(fixture(annotated=False))
    def test_Code0_is_provenance_not_Java_callable(self):
        with self.assertRaisesRegex(ValueError,'declaration differs'):project(fixture(native_code=b'\x01\xb0'))
    def test_raw_Class_digest_change_rejected(self):
        f=fixture()
        with self.assertRaisesRegex(ValueError,'Class bytes'):project(f,raw_class=f.raw_class+b'\0')
    def test_selected_caller_Code_proof_required(self):
        with self.assertRaisesRegex(ValueError,'not selected'):project(fixture(),selected_methods={})
    def test_caller_outside_current_namespace_rejected(self):
        f=fixture();f.caller['id']=40;f.selected['90']['class_id']=40
        with self.assertRaisesRegex(ValueError,'Caller Type ID'):project(f)
    def test_missing_or_wrong_control_type_rejected(self):
        with self.assertRaisesRegex(ValueError,'trailing'):project(fixture('(Ljava/lang/Object;I)Ljava/lang/Object;'))
    def test_primitive_return_outside_initial_domain_rejected(self):
        with self.assertRaisesRegex(ValueError,'Object/int'):project(fixture('(Ljava/lang/invoke/MemberName;)I'))
    def test_observed_void_return_keeps_three_users_and_four_raw_arguments(self):
        model=project(fixture('(Ljava/lang/Object;ILjava/lang/Object;Ljava/lang/invoke/MemberName;)V'))
        self.assertEqual(model['user_parameter_type_IDs'],[1,8,1])
        self.assertEqual((model['user_argument_count'],model['raw_argument_count']),(3,4))
        self.assertEqual(model['full_return_type_ID'],12)
        self.assertEqual(model['canonical_return_type_ID'],12)
        self.assertEqual(model['canonical_parameter_type_IDs'],[1,8,1,2])
        self.assertIn(' DWORD 3,12,20,',API.data_assembly([model]))
        self.assertFalse(model['implicit_MethodHandle_receiver'])
    def test_void_is_not_a_user_parameter(self):
        with self.assertRaisesRegex(ValueError,'Void parameter'):
            project(fixture('(VLjava/lang/invoke/MemberName;)V'))
    def test_void_signature_key_is_distinct_from_Object_result(self):
        void=project(fixture('(Ljava/lang/Object;ILjava/lang/invoke/MemberName;)V'))
        obj=project(fixture())
        self.assertEqual(void['canonical_parameter_type_IDs'],obj['canonical_parameter_type_IDs'])
        self.assertNotEqual(void['canonical_BSGN_hex'],obj['canonical_BSGN_hex'])
    def test_zero_user_void_has_only_control_argument(self):
        model=project(fixture('(Ljava/lang/invoke/MemberName;)V'))
        self.assertEqual((model['user_argument_count'],model['raw_argument_count']),(0,1))
        self.assertEqual(model['canonical_return_type_ID'],12)
    def test_float_or_long_user_slots_outside_initial_domain_rejected(self):
        for descriptor in ('(FLjava/lang/invoke/MemberName;)Ljava/lang/Object;',
                           '(JLjava/lang/invoke/MemberName;)Ljava/lang/Object;'):
            with self.subTest(descriptor=descriptor):
                with self.assertRaisesRegex(ValueError,'Object/int'):project(fixture(descriptor))
    def test_full_String_parameter_is_not_silently_erased_to_Object(self):
        with self.assertRaisesRegex(ValueError,'Object/int'):
            project(fixture('(Ljava/lang/String;Ljava/lang/invoke/MemberName;)Ljava/lang/Object;'))
    def test_no_user_argument_still_has_one_control(self):
        model=project(fixture('(Ljava/lang/invoke/MemberName;)Ljava/lang/Object;'))
        self.assertEqual((model['user_argument_count'],model['raw_argument_count']),(0,1))
    def test_Site_only_data_does_not_duplicate_canonical_pool_or_publish_key(self):
        model=project(fixture());text=API.data_assembly([model])
        self.assertIn(' DWORD 2,1,20,',text)
        self.assertNotIn('PUBLIC boom_mhn_invoke_exact_pool',text)
        self.assertNotIn(model['signature_symbol']+' LABEL',text)
    def test_duplicate_site_rejected(self):
        model=project(fixture())
        with self.assertRaisesRegex(ValueError,'Unique'):API.data_assembly([model,model])
    def test_corrupted_user_control_population_rejected(self):
        model=project(fixture());model['user_argument_count']=3
        with self.assertRaisesRegex(ValueError,'population'):API.data_assembly([model])
    def test_wrapper_preserves_raw_ctx_argv_and_uses_explicit_site_pool(self):
        model=project(fixture());text=API.wrapper_assembly(model)
        self.assertIn(' lea r8,'+model['site_symbol'],text)
        self.assertIn(' lea r9,boom_mhn_invoke_exact_pool',text)
        self.assertIn('jmp boom_mhn_link_static_external',text)
        self.assertNotIn('boom_m100',text)
        self.assertNotIn('mov rcx',text)
    def test_original_gate_inverse_only_changes_private_mode_predicate(self):
        text,inverse=API.render_runtime()
        self.assertTrue(inverse['original_pool_gate']['exact_source_inverse'])
        self.assertFalse(inverse['auto_publish']);self.assertEqual(inverse['new_oop_roots'],[])
        self.assertIn('call boom_mhn_intrinsic_signature_invoke',text)
        self.assertNotIn('call boom_mhn_intrinsic_owner_intern',text)
    def test_batch_retains_complete_wrapper_bodies_and_local_Site_data(self):
        model=project(fixture());text,inverse=API.batch_assembly([model])
        self.assertTrue(inverse['all_original_wrapper_bodies_byte_exact'])
        self.assertTrue(inverse['wrapper_source_inverses'][0]['source_inverse_equal'])
        self.assertIn('PUBLIC '+model['site_symbol'],text)
        self.assertNotIn('EXTERN '+model['site_symbol'],text)
        self.assertEqual(text.count('EXTERN boom_mhn_link_static_external:PROC'),1)


if __name__=='__main__':unittest.main()
