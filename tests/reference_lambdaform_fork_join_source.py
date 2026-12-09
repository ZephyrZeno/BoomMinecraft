"""Portable fork/join graph cases; no synthetic case establishes game startup."""
from pathlib import Path
import importlib.util,unittest
ROOT=Path(__file__).resolve().parents[1];s=importlib.util.spec_from_file_location('fork_join_trace_API',ROOT/'scripts/reference-lambdaform-call-trace-source.py');G=importlib.util.module_from_spec(s);s.loader.exec_module(G)
O='Ljava/lang/Object;'
class ForkJoin:
    def __init__(self,filters,inputs=None,join=None):
        self.filters=filters;self.inputs=inputs or list(range(filters));self.join=join if join is not None else list(range(filters));self.parameters=filters+2
        self.cp=[None,(7,'holder'),(7,'handle')]+[(9,'field'+str(i))for i in range(filters+1)]+[(10,'unary'),(10,'join')];self.unary=filters+4;self.binary=filters+5;self.methods=[dict(name='invoke',descriptor='('+O*self.parameters+')'+O,access=8)]
        code=bytearray([42,192,0,1,75]);self.PCs=[]
        def field(index):code.extend([42,180,0,index+3,192,0,2])
        for i,parameter in enumerate(self.inputs):
            field(i);code.extend([25,2+parameter]);self.PCs.append(len(code));code.extend([182,0,self.unary,58,self.parameters+i])
        field(filters)
        for index in self.join:code.extend([25,self.parameters+index])
        self.PCs.append(len(code));code.extend([182,0,self.binary,176]);self.body=dict(bytes=bytes(code),max_stack=max(2,len(self.join)+1),max_locals=self.parameters+filters,handlers=[])
    def code(self,method):return self.body
    def class_name(self,index):return {1:'java/lang/invoke/BoundMethodHandle$Species_LLL',2:'java/lang/invoke/MethodHandle'}[index]
    def member(self,index):
        if index in(self.unary,self.binary):return dict(owner=self.class_name(2),name='invokeBasic',descriptor='('+O*(1 if index==self.unary else len(self.join))+')'+O,interface=False)
        return dict(owner=self.class_name(1),name='argL'+str(index-3),descriptor=O)
class ForkJoinTests(unittest.TestCase):
    def test_variable_width_forks_preserve_all_results_and_vectors(self):
        for count in(2,3,4,8,16):
            for reverse in(False,True):
                with self.subTest(count=count,reverse=reverse):
                    order=list(reversed(range(count)))if reverse else list(range(count));raw=ForkJoin(count,inputs=order,join=order);g=G.graph(raw);parameters=list(range(100,100+raw.parameters));fields={i+3:200+i for i in range(count+1)};returns=list(range(1000,1000+count))+[9000];rows,result=G.expected(g,parameters,fields,returns)
                    self.assertEqual([r['PC']for r in rows],raw.PCs);self.assertEqual(len(rows),count+1);self.assertEqual(result,9000)
                    self.assertEqual([r['arguments']for r in rows[:-1]],[[parameters[2+i]]for i in order]);self.assertEqual(rows[-1]['arguments'],[returns[i]for i in order]);self.assertEqual(len(g['shape']['invoke_sites']),2)
    def test_duplicate_consumption_does_not_merge_filter_invocations(self):
        raw=ForkJoin(3,join=[0,0,2]);g=G.graph(raw);rows,result=G.expected(g,list(range(100,105)),{i+3:200+i for i in range(4)},[901,902,903,904]);self.assertEqual(len(rows),4);self.assertEqual(rows[-1]['arguments'],[901,901,903]);self.assertEqual(result,904)
    def test_effect_only_filter_is_still_in_the_trace(self):
        raw=ForkJoin(3,join=[2,0]);g=G.graph(raw);rows,_=G.expected(g,list(range(100,105)),{i+3:200+i for i in range(4)},[901,902,903,904]);self.assertEqual([r['arguments']for r in rows[:-1]],[[102],[103],[104]]);self.assertEqual(rows[-1]['arguments'],[903,901]);self.assertEqual(len(rows),4)
    def test_join_stack_and_intermediate_local_maps_are_complete(self):
        raw=ForkJoin(8,join=list(reversed(range(8))));g=G.graph(raw);maps={r['pc']:r for r in g['shape']['expected_reference_maps']};last=maps[raw.PCs[-1]];self.assertEqual(last['local_slots'],list(range(raw.parameters+8)));self.assertEqual(last['operand_values'],list(range(9)))
    def test_parameter_and_result_perturbations_change_only_their_edges(self):
        raw=ForkJoin(3);g=G.graph(raw);fields={i+3:200+i for i in range(4)};a,_=G.expected(g,[100,101,102,103,104],fields,[901,902,903,904]);b,_=G.expected(g,[100,101,102,0,104],fields,[901,0,903,904]);self.assertEqual(a[0],b[0]);self.assertEqual(b[1]['arguments'],[0]);self.assertEqual(b[-1]['arguments'],[901,0,903])
if __name__=='__main__':unittest.main()
