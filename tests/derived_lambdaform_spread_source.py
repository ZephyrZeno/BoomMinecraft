"""Pure dataflow fixtures, not original/native/game execution evidence."""
from pathlib import Path
import copy,importlib.util,unittest
ROOT=Path(__file__).resolve().parents[1]
s=importlib.util.spec_from_file_location('spread_dataflow_test_API',ROOT/'scripts/derived-lambdaform-spread-source.py')
F=importlib.util.module_from_spec(s);s.loader.exec_module(F)

class RawFixture:
    def __init__(self):
        self.methods=[dict(name='invoke',descriptor='(Ljava/lang/Object;Ljava/lang/Object;)Ljava/lang/Object;',access=8),dict(name='<clinit>',descriptor='()V',access=8)]
        self.cp=[None,(7,0),(7,0),(9,0),(10,0),(7,0),(10,0)]
        self.classes={1:F.ARRAY,2:'java/lang/invoke/BoundMethodHandle$Species_L',5:'java/lang/invoke/MethodHandle'}
        self.members={3:dict(owner=self.classes[2],name='argL0',descriptor=F.OBJECT),4:copy.deepcopy(F.CHECK),6:dict(owner=self.classes[5],name='invokeBasic',descriptor='(Ljava/lang/Object;)Ljava/lang/Object;',interface=False)}
        self.body=bytes([43,4,184,0,4,43,192,0,1,3,50,77,42,192,0,2,180,0,3,192,0,5,44,182,0,6,176])
        self.patch={}
    def code(self,method):return dict(bytes=self.body,max_stack=3,max_locals=3,handlers=[],**self.patch)
    def class_name(self,index):return self.classes[index]
    def member(self,index):return self.members[index]

class SpreadDataflow(unittest.TestCase):
    def test_complete_original_instruction_stream_and_effect_order(self):
        raw=RawFixture();shape=F.entry_shape(raw)
        self.assertEqual(shape['program'],list(F.C.I.stream(raw.body)))
        self.assertEqual(shape['static_sites'],[dict(constant=4,member=F.CHECK,PCs=[2])])
        self.assertEqual([row['PC'] for row in shape['array_loads']],[10])
        self.assertEqual(shape['invoke_PCs'],[23])
        self.assertEqual([list(row)[0] for row in shape['ordered_call_expressions']],['ordinary_static_constant','invoke_constant'])
        self.assertEqual(shape['entry_result_descriptor'],F.OBJECT)

    def test_reference_maps_keep_array_roots_and_exclude_integer_operands(self):
        maps={row['pc']:row for row in F.entry_shape(RawFixture())['expected_reference_maps']}
        self.assertEqual(maps[2]['operand_values'],[0])
        self.assertEqual(maps[10]['operand_values'],[0])
        self.assertEqual(maps[23]['operand_values'],[0,1])
        self.assertEqual(maps[23]['local_slots'],[0,1,2])
        self.assertEqual(maps[26]['operand_values'],[0])

    def test_integer_index_is_an_expression_not_an_aliased_element(self):
        a=RawFixture();b=RawFixture();b.body=b.body[:9]+bytes([4])+b.body[10:]
        x,y=F.entry_shape(a),F.entry_shape(b)
        self.assertEqual(x['array_loads'][0]['index'],dict(integer=0))
        self.assertEqual(y['array_loads'][0]['index'],dict(integer=1))
        self.assertNotEqual(x['result_expression'],y['result_expression'])

    def test_parameter_count_and_dropped_inputs_are_declaration_derived(self):
        raw=RawFixture();raw.methods[0]['descriptor']='(Ljava/lang/Object;Ljava/lang/Object;Ljava/lang/Object;)Ljava/lang/Object;'
        shape=F.entry_shape(raw)
        self.assertEqual(shape['parameter_count'],3)
        self.assertEqual(shape['used_parameter_locals'],[0,1])
        self.assertEqual(shape['dropped_parameter_locals'],[2])

    def test_wrong_ordinary_static_members_remain_closed(self):
        for key,value in [('owner','p/Other'),('name','other'),('descriptor','(Ljava/lang/Object;)V'),('interface',True)]:
            with self.subTest(key=key):
                raw=RawFixture();raw.members[4][key]=value
                with self.assertRaises(ValueError):F.entry_shape(raw)

    def test_interface_or_field_tag_is_not_a_static_methodref(self):
        for tag in [9,11]:
            raw=RawFixture();raw.cp[4]=(tag,0)
            with self.assertRaises(ValueError):F.entry_shape(raw)

    def test_primitive_nested_and_other_component_arrays_are_not_object_array(self):
        for name in ['[I','[[Ljava/lang/Object;','[Ljava/lang/String;']:
            raw=RawFixture();raw.classes[1]=name
            with self.assertRaises(ValueError):F.entry_shape(raw)

    def test_aaload_requires_a_source_typed_array_not_bare_object(self):
        raw=RawFixture();raw.classes[1]='java/lang/Object'
        with self.assertRaises(ValueError):F.entry_shape(raw)

    def test_reference_index_is_rejected(self):
        raw=RawFixture();raw.body=raw.body[:9]+bytes([1])+raw.body[10:]
        with self.assertRaises(ValueError):F.entry_shape(raw)

    def test_missing_static_check_does_not_use_the_new_contract(self):
        raw=RawFixture();raw.body=raw.body[5:]
        with self.assertRaises(ValueError):F.entry_shape(raw)

    def test_branch_handler_stack_and_local_overflow_rejected(self):
        for body,patch in [(bytes([167,0,3]),{}),(None,dict(handlers=[dict(start=0,end=1,target=1,catch_type=None)])),(None,dict(max_stack=0)),(None,dict(max_locals=0))]:
            raw=RawFixture()
            if body is not None:raw.body=body
            def code(method,raw=raw,patch=patch):
                value=dict(bytes=raw.body,max_stack=3,max_locals=3,handlers=[]);value.update(patch);return value
            raw.code=code
            with self.assertRaises(ValueError):F.entry_shape(raw)

    def test_result_type_and_complete_terminal_stack_are_exact(self):
        for opcode in [172,177]:
            raw=RawFixture();raw.body=raw.body[:-1]+bytes([opcode])
            with self.assertRaises(ValueError):F.entry_shape(raw)

    def test_original_typed_contract_stays_closed(self):
        with self.assertRaises(ValueError):F.BASE.entry_shape(RawFixture())

    def test_projection_has_a_complete_inverse_and_no_fixed_capture_pcs(self):
        proof=F.DATAFLOW_SOURCE_INVERSE
        self.assertTrue(proof['whole_original_function_inverse'])
        self.assertEqual(len(proof['edits']),len(F.typed_changes)+len(F.spread_changes))
        self.assertTrue(all('pc ==' not in row['after'] for row in proof['edits']))

if __name__=='__main__':unittest.main()
