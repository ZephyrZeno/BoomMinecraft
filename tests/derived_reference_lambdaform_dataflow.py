"""Portable structural tests; synthetic programs are not vanilla evidence."""
from pathlib import Path
import importlib.util,unittest

ROOT=Path(__file__).resolve().parents[1]
s=importlib.util.spec_from_file_location('reference_dataflow_portable',ROOT/'scripts/derived-reference-lambdaform-source.py')
F=importlib.util.module_from_spec(s);s.loader.exec_module(F)
OBJECT='Ljava/lang/Object;'

class Program:
    def __init__(self,parameters,forward,calls):
        self.cp=[None,(7,'holder'),(7,'handle'),(9,'field0'),(10,'invoke'),(9,'field1')]
        self.methods=[dict(name='invoke',descriptor='('+OBJECT*parameters+')'+OBJECT,access=8)]
        code=bytearray([42,192,0,1,75]);self.calls=[]
        def local(op,index):code.extend([op,index])
        for index in range(calls):
            code.extend([42,180,0,3 if index%2==0 else 5,192,0,2])
            local(25,forward if index==0 else parameters+index-1)
            self.calls.append(len(code));code.extend([182,0,4]);local(58,parameters+index)
        local(25,parameters+calls-1);code.append(176)
        self.body=dict(bytes=bytes(code),max_stack=2,max_locals=parameters+calls,handlers=[])
    def code(self,method):return self.body
    def class_name(self,index):return {1:'java/lang/invoke/BoundMethodHandle$Species_LL',2:'java/lang/invoke/MethodHandle'}[index]
    def member(self,index):
        if index==4:return dict(owner='java/lang/invoke/MethodHandle',name='invokeBasic',descriptor='('+OBJECT+')'+OBJECT,interface=False)
        return dict(owner=self.class_name(1),name='argL'+str(index==5 and 1 or 0),descriptor=OBJECT)

class ReferenceDataflowTests(unittest.TestCase):
    def test_parameter_and_call_counts_do_not_select_templates(self):
        for parameters in (2,3,5,10,31):
            for calls in (1,2,4,7):
                with self.subTest(parameters=parameters,calls=calls):
                    raw=Program(parameters,parameters-1,calls);shape=F.entry_shape(raw)
                    self.assertEqual(shape['invoke_PCs'],raw.calls)
                    self.assertEqual(shape['parameter_count'],parameters)
                    self.assertEqual(shape['used_parameter_locals'],[0,parameters-1])
                    self.assertEqual(len(shape['fields']),min(calls,2))
                    maps={r['pc']:r for r in shape['expected_reference_maps']}
                    for index,pc in enumerate(raw.calls):
                        self.assertEqual(maps[pc]['local_slots'],list(range(parameters+index)))
                        self.assertEqual(maps[pc]['operand_values'],[0,1])
                    self.assertEqual(maps[shape['return_PC']]['local_slots'],list(range(parameters+calls)))
                    self.assertEqual(maps[shape['return_PC']]['operand_values'],[0])
    def test_changed_legal_argument_changes_expression(self):
        a,b=map(F.entry_shape,(Program(5,1,4),Program(5,4,4)))
        self.assertNotEqual(a['result_expression'],b['result_expression'])
        self.assertEqual(a['used_parameter_locals'],[0,1]);self.assertEqual(b['used_parameter_locals'],[0,4])
    def test_descriptor_domain_is_explicit(self):
        for descriptor in ['()'+OBJECT,'('+OBJECT*32+')'+OBJECT,'(I)'+OBJECT,'('+OBJECT+')I','([Ljava/lang/Object;)'+OBJECT]:
            with self.subTest(descriptor=descriptor),self.assertRaises(ValueError):F.object_parameters(descriptor)
    def test_no_handler_or_primitive_domain_is_silently_admitted(self):
        raw=Program(3,2,2);raw.body['handlers']=[dict(start=0,end=1,target=1,catch_type=None)]
        with self.assertRaises(ValueError):F.entry_shape(raw)
        raw=Program(3,2,2);raw.body['bytes']=b'\x03'+raw.body['bytes']
        with self.assertRaises(ValueError):F.entry_shape(raw)

if __name__=='__main__':unittest.main()
