"""Portable source-expression placement tests, not vanilla execution evidence."""
from pathlib import Path
import copy,importlib.util,unittest
ROOT=Path(__file__).resolve().parents[1];s=importlib.util.spec_from_file_location('order_placement_test',ROOT/'tests/derived_reference_lambdaform_multidomain_order_native.py');M=importlib.util.module_from_spec(s);s.loader.exec_module(M)
def shape(parameters,first,other,position):
    receiver=lambda cp:dict(cast='java/lang/invoke/MethodHandle',value=dict(field_constant=cp,receiver=dict(cast='Holder',value=dict(parameter=0))))
    unary=dict(invoke_constant=22,receiver=receiver(16),arguments=[dict(parameter=first)]);args=[dict(parameter=other)];args.insert(position,unary)
    value=dict(parameter_count=parameters,result_expression=dict(invoke_constant=28,receiver=receiver(25),arguments=args),invoke_sites=[dict(constant=22,invocation_descriptor='(Ljava/lang/Object;)Ljava/lang/Object;'),dict(constant=28,invocation_descriptor='(Ljava/lang/Object;Ljava/lang/Object;)Ljava/lang/Object;')],invoke_PCs=[9,23],used_parameter_locals=sorted([0,first,other]),holder='Holder',program=[dict(opcode=180,pc=5)])
    fields=[dict(constant=cp,holder=99,reference=True,storage_bytes=8,offset=offset)for cp,offset in[(16,40),(25,32)]]
    return value,fields
class PlacementTests(unittest.TestCase):
    def test_positions_and_local_counts_do_not_choose_a_PC_template(self):
        for count in(3,4,8,31):
            for first,other in[(1,count-1),(count-1,1)]:
                for position in(0,1):
                    with self.subTest(count=count,first=first,position=position):
                        p=M.placement(*shape(count,first,other,position));self.assertEqual((p['first_parameter'],p['other_parameter'],p['intermediate_position']),(first,other,position));self.assertEqual((p['first_field'],p['second_field']),(5,4))
                        args=M.arguments(p,100,200,300,999);self.assertEqual((args[0],args[first],args[other]),(100,200,300));self.assertTrue(all(v==999 for i,v in enumerate(args)if i not in(0,first,other)))
    def test_changed_source_position_changes_the_oracle(self):
        a=M.placement(*shape(4,2,3,0));b=M.placement(*shape(4,3,2,1));self.assertNotEqual(a,b);self.assertEqual(M.arguments(a,100,200,300,999),[100,999,200,300]);self.assertEqual(M.arguments(b,100,200,300,999),[100,999,300,200])
    def test_incomplete_or_coalesced_input_flow_is_explicitly_rejected(self):
        for modify in(lambda s:s.update(used_parameter_locals=[0,2]),lambda s:s.update(invoke_PCs=[9]),lambda s:s['result_expression']['arguments'].clear(),lambda s:s['invoke_sites'][1].update(invocation_descriptor='(Ljava/lang/Object;)Ljava/lang/Object;')):
            s,f=shape(4,2,3,0);modify(s)
            with self.assertRaises(ValueError):M.placement(s,f)
        with self.assertRaises(ValueError):M.placement(*shape(4,2,2,0))
    def test_field_provenance_is_not_guessed_from_offsets(self):
        for change in(dict(offset=3),dict(offset=64),dict(reference=False),dict(storage_bytes=4),dict(holder=98)):
            s,f=shape(4,2,3,0);f[0].update(change)
            with self.assertRaises(ValueError):M.placement(s,f)
    def test_source_PC_is_carried_not_replaced_by_old_fixture_PC(self):
        s,f=shape(4,2,3,0);s['program'][0]['pc']=71;self.assertEqual(M.placement(s,f)['first_field_PC'],71)
if __name__=='__main__':unittest.main()
