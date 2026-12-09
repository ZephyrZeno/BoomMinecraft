"""Portable equivalence/error/close tests for verifier collection scheduling."""
from pathlib import Path
import gc,importlib.util,unittest
ROOT=Path(__file__).resolve().parents[1]
s=importlib.util.spec_from_file_location('collector_tests_API',ROOT/'scripts/coff-pe-retained-collector-source.py');M=importlib.util.module_from_spec(s);s.loader.exec_module(M)
class Object:
    def __init__(self,value,closed):self.value=value;self.closed=closed
    def close(self):self.closed.append(self.value)
def original(values,known,closed):
    rows=[]
    for value in values:
        coff=Object(value,closed)
        try:
            if value==0:continue
            if value<0:raise ValueError('original byte/relocation failure')
            known[value]=value*2;rows.append(value)
        finally:coff.close();gc.collect()
    return rows
def wrong_result(values):
    coff=values
    try:return gc.collect()
    finally:coff.close();gc.collect()
class CollectorTests(unittest.TestCase):
    def test_full_results_mutations_and_close_order_are_identical(self):
        for interval in(1,2,3,16,256):
            with self.subTest(interval=interval):
                fn,c,proof=M.bind(original,every=interval);old={};new={};a=[];b=[];values=list(range(19))
                self.assertEqual(original(values,old,a),fn(values,new,b));self.assertEqual(old,new);self.assertEqual(a,b);self.assertEqual(b,values)
                self.assertEqual(c.polls,19);self.assertEqual(c.collections,(19+interval-1)//interval);self.assertTrue(c.flushed);self.assertTrue(proof['whole_original_code_object_reused'])
    def test_failure_is_propagated_after_close_and_flush(self):
        fn,c,_=M.bind(original);closed=[];known={}
        with self.assertRaisesRegex(ValueError,'original byte/relocation failure'):fn([1,0,-1,7],known,closed)
        self.assertEqual(closed,[1,0,-1]);self.assertEqual(known,{1:2});self.assertEqual((c.polls,c.collections,c.flushed),(3,1,True))
    def test_no_objects_does_not_invent_a_collection(self):
        fn,c,_=M.bind(original);self.assertEqual(fn([],{},[]),[]);self.assertEqual((c.polls,c.collections),(0,0));self.assertTrue(c.flushed)
    def test_observed_gc_results_are_not_projected(self):
        with self.assertRaises(ValueError):M.bind(wrong_result)
    def test_interval_is_bounded_and_not_boolean(self):
        for value in(0,-1,257,True,1.5,'16'):
            with self.subTest(value=value),self.assertRaises(ValueError):M.bind(original,every=value)
if __name__=='__main__':unittest.main()
