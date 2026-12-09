"""Portable call-graph tests; synthetic programs are not vanilla evidence."""
from pathlib import Path
import copy,importlib.util,unittest
ROOT=Path(__file__).resolve().parents[1]
def load(name,path):
    s=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
G=load('call_trace_tests_API',ROOT/'scripts/reference-lambdaform-call-trace-source.py');T=load('call_trace_tests_programs',ROOT/'tests/derived_reference_lambdaform_multidomain.py')
class CallTraceTests(unittest.TestCase):
    def test_all_calls_and_variable_domains_are_preserved(self):
        for count in(2,4,8,31):
            for domains in([4],[4,6],[6,4],[4,6,4],[4,7],[4,6,7,6,4]):
                with self.subTest(count=count,domains=domains):
                    raw=T.Program(count,domains);g=G.graph(raw);p=[100]+list(range(101,100+count));returns=list(range(1000,1000+len(domains)));rows,result=G.expected(g,p,{3:200,5:300},returns)
                    self.assertEqual(result,returns[-1]);self.assertEqual([r['constant']for r in rows],domains)
                    for i,row in enumerate(rows):self.assertEqual(row['receiver'],200 if i%2==0 else 300);self.assertEqual(row['arguments'][0],returns[i-1]if i else p[-1])
    def test_equal_repeated_calls_keep_distinct_PC_results(self):
        raw=T.Program(4,[4,4]);code=bytearray(raw.body['bytes']);second=raw.calls[1][1];code[second-1]=3;field=[p for p in G.F.C.I.stream(code)if p['opcode']==180][1];code[field['pc']+2]=3;raw.body['bytes']=bytes(code);g=G.graph(raw)
        rows,result=G.expected(g,[100,101,102,103],{3:200,5:300},[901,902]);self.assertEqual([r['arguments']for r in rows],[[103],[103]]);self.assertEqual(result,902);self.assertEqual(len({r['PC']for r in rows}),2)
    def test_discarded_result_does_not_erase_an_invocation(self):
        raw=T.Program(4,[4,6]);code=bytearray(raw.body['bytes']);code[-2]=3;raw.body['bytes']=bytes(code);g=G.graph(raw);rows,result=G.expected(g,[100,101,102,103],{3:200,5:300},[901,902]);self.assertEqual(len(rows),2);self.assertEqual(result,103)
    def test_forward_reference_and_incomplete_results_are_rejected(self):
        g=G.graph(T.Program(4,[4,6]))
        with self.assertRaises(ValueError):G.expected(g,[100,101,102,103],{3:200,5:300},[900])
        bad=copy.deepcopy(g);bad['calls'][0]['expression']['arguments']=[dict(invoke_constant=4,trace_PC=bad['calls'][1]['PC'])]
        with self.assertRaises(ValueError):G.expected(bad,[100,101,102,103],{3:200,5:300},[900,901])
    def test_source_maps_and_result_expression_are_unchanged(self):
        raw=T.Program(8,[4,6,7,4]);self.assertEqual(G.graph(raw)['shape'],G.F.entry_shape(raw))
if __name__=='__main__':unittest.main()
