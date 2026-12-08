import copy
import importlib.util
from pathlib import Path
import unittest

s=importlib.util.spec_from_file_location('generated_code_revalidation_test_API',Path(__file__).resolve().parents[1]/'scripts/generated-code-revalidation-source.py');A=importlib.util.module_from_spec(s);s.loader.exec_module(A)


class CodeRevalidationTests(unittest.TestCase):
    def compiler(self):
        refs=[dict(path='C:/fixture/'+p,digest=dict(size=1,sha256=p))for p in('emitter','numeric','tool')]
        current={r['path']:r for r in refs}
        build=dict(verified=True,all_processes_hidden_and_captured=True,inputs_before_after_equal=True,game_runtime_built=False,library_Source=refs[:2],tool=refs[2],runs=[dict(stage=s,exit_code=0,CreateNoWindow=True)for s in('test-source','test-emitter','build')])
        return build,refs[:2],current
    def test_current_compiler_requires_full_exact_live_source_and_tool(self):
        build,refs,current=self.compiler();proof=A.require_current_compiler(build,refs,current.__getitem__)
        self.assertTrue(proof['current_inputs_equal']);self.assertFalse(proof['stale_receipts_accepted'])
        current[refs[0]['path']]=dict(refs[0],digest=dict(size=2,sha256='changed'))
        with self.assertRaises(ValueError):A.require_current_compiler(build,refs,current.__getitem__)
    def test_incomplete_source_set_changed_binary_and_failed_build_are_rejected(self):
        for change in('source','tool','build'):
            build,refs,current=self.compiler()
            if change=='source':build['library_Source']=build['library_Source'][:1]
            if change=='tool':current[build['tool']['path']]=dict(build['tool'],digest=dict(size=2,sha256='changed'))
            if change=='build':build['runs'][-1]['exit_code']=1
            with self.assertRaises(ValueError):A.require_current_compiler(build,refs,current.__getitem__)
        build,refs,current=self.compiler();del build['inputs_before_after_equal']
        with self.assertRaises(ValueError):A.require_current_compiler(build,refs,current.__getitem__)
    def fixture(self):
        binding=dict(kind='InstanceField',field_id=8,holder=1,declared_slot=1,offset=0,storage_bytes=8)
        previous=dict(field=dict(binding,protected_receiver=3));previous['field'].pop('kind')
        record=dict(hidden=False,definition_profile='ordinary-generated-named-Class-v1',type_id=3,inherited_fields=[dict(member=dict(owner=1,index=1),reference=True,offset=0,storage_bytes=8)])
        source='boom_batch_field_record8 DWORD 0464D4150h,1,2,8,1,0\n QWORD OFFSET boom_batch_field_rows8\nboom_batch_field_rows8 LABEL DWORD\n DWORD 1,0\n DWORD 3,0\n.code\nboom_field_map8 PROC\n lea r8,boom_batch_field_record8\n lea r9,boom_runtime_type_map\n jmp boom_field_address\nboom_field_map8 ENDP\n'
        ranges='boom_java_unsafe_field_ranges LABEL DWORD\n DWORD 0,7\n DWORD 7,2\n'
        return previous,binding,record,source,ranges
    def test_actual_subclass_map_is_required_without_changing_original_field(self):
        args=self.fixture();before=copy.deepcopy(args[0]);new,proof=A.inherited_metadata(*args)
        self.assertEqual(args[0],before);self.assertEqual(new['field']['address_map_id'],8)
        self.assertTrue(proof['actual_map_contains_subclass'])
    def test_wrong_map_receiver_offset_or_current_field_id_is_rejected(self):
        for before,after in[(' DWORD 3,0',' DWORD 2,0'),(' DWORD 3,0',' DWORD 3,8'),('1,2,8,1,0','1,3,8,1,0')]:
            args=list(self.fixture());args[3]=args[3].replace(before,after)
            with self.assertRaises(ValueError):A.inherited_metadata(*args)
        args=list(self.fixture());args[4]=args[4].replace(' DWORD 7,2',' DWORD 8,2')
        with self.assertRaises(ValueError):A.inherited_metadata(*args)
    def test_envelope_preserves_every_fresh_method_body(self):
        body='boom_m9 PROC\n jmp boom_m9_body\nboom_m9 ENDP\nboom_m9_body PROC FRAME\n .endprolog\n call boom_field_map8\n ret\nboom_m9_body ENDP\n'
        text,proof=A.assembly_envelope(dict(assembly=body,methods=[dict(method_uid=9,assembly=body)]))
        self.assertIn(body,text);self.assertIn('EXTERN boom_field_map8:PROC',text)
        self.assertEqual(proof['exports'],['boom_m9','boom_m9_body'])
        with self.assertRaises(ValueError):A.assembly_envelope(dict(assembly=body+'\n',methods=[dict(method_uid=9,assembly=body)]))


if __name__=='__main__':unittest.main()
