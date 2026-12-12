"""Synthetic accounting tests only; no original Class admission or execution."""
from pathlib import Path
import copy,hashlib,importlib.util,unittest
ROOT=Path(__file__).resolve().parents[1]
s=importlib.util.spec_from_file_location('intake_partition_suite',ROOT/'scripts/current-hidden-intake-partition-source.py');M=importlib.util.module_from_spec(s);s.loader.exec_module(M)

def fixture():
    class Blob:
        def __init__(self,data):self.data=data
        def read_bytes(self):return self.data
    class IO:
        def __init__(self):self.values={};self.bytes={}
        def read(self,ref):return copy.deepcopy(self.values[ref['path']])
        def checked(self,ref):return Blob(self.bytes[ref['path']])
    io=IO()
    def raw(name,body):
        data=b'\xca\xfe\xba\xbe'+body;ref=dict(path=name,digest=dict(size=len(data),sha256=hashlib.sha256(data).hexdigest()));io.bytes[name]=data;return ref
    before=raw('old.class',b'old');new=raw('new.class',b'new');build={'path':'actual-build'};pe={'path':'actual-PE'}
    context=dict(namespace=dict(templates=[dict(index=0,class_file=before)]),actual_parent_ref=build,current_PE=pe)
    def observation(name,cf):
        q={'path':name+'-Source'};io.values[q['path']]=dict(verified=True,schema='typed',parent_build=build,class_file=cf,entry_shape={'ordered':True})
        ref={'path':name};same=cf['digest']==before['digest'];io.values[name]=dict(verified=True,actual_build=build,actual_PE=pe,requested_Classfile=cf,
            complete_template_byte_comparisons=[dict(index=0,Classfile=before,byte_equal=same)],matching_template_indices=[0] if same else [],
            current_source_qualification=dict(qualified=True,Source=q,shape={'ordered':True}));return ref
    return io,context,observation('next',new),observation('installed',before)

class Partition(unittest.TestCase):
    def run_partition(self,io,c,refs):return M.partition(io,c,refs,accepted_schemas={'typed'})
    def test_dedup_keeps_every_observation_and_no_mutation(self):
        io,c,new,old=fixture();before=copy.deepcopy((c,io.values));r=self.run_partition(io,c,[new,new])
        self.assertEqual(r['observed_requests'],2);self.assertEqual(r['qualified_unique_Classfiles'],1);self.assertEqual(r['accepted_frontiers'],[new])
        self.assertEqual(r['observations'][1]['duplicate_of'],0);self.assertEqual((c,io.values),before)
    def test_existing_template_is_not_added_again(self):
        io,c,new,old=fixture();r=self.run_partition(io,c,[old]);self.assertFalse(r['accepted_frontiers']);self.assertEqual(r['pending'][0]['matching_template_indices'],[0])
    def test_unqualified_duplicate_is_not_dropped(self):
        io,c,new,old=fixture();bad={'path':'bad'};io.values['bad']=copy.deepcopy(io.values['next']);io.values['bad']['current_source_qualification']={'qualified':False,'reason':'separate operation'}
        r=self.run_partition(io,c,[new,bad]);self.assertEqual(len(r['pending']),1);self.assertFalse(r['all_captured_variants_supported'])
    def test_other_qualified_family_stays_pending(self):
        io,c,new,old=fixture();io.values['next-Source']['schema']='spread';r=self.run_partition(io,c,[new]);self.assertEqual(r['pending'][0]['pending_reason'],'qualified_source_family_not_selected')
    def test_wrong_actual_parent_rejected(self):
        io,c,new,old=fixture();io.values['next']['actual_build']={}
        with self.assertRaises(ValueError):self.run_partition(io,c,[new])
    def test_wrong_actual_PE_rejected(self):
        io,c,new,old=fixture();io.values['next']['actual_PE']={}
        with self.assertRaises(ValueError):self.run_partition(io,c,[new])
    def test_missing_comparison_rejected(self):
        io,c,new,old=fixture();io.values['next']['complete_template_byte_comparisons']=[]
        with self.assertRaises(ValueError):self.run_partition(io,c,[new])
    def test_false_comparison_rejected(self):
        io,c,new,old=fixture();io.values['next']['complete_template_byte_comparisons'][0]['byte_equal']=True
        with self.assertRaises(ValueError):self.run_partition(io,c,[new])
    def test_false_match_set_rejected(self):
        io,c,new,old=fixture();io.values['next']['matching_template_indices']=[0]
        with self.assertRaises(ValueError):self.run_partition(io,c,[new])
    def test_wrong_original_bytes_rejected(self):
        io,c,new,old=fixture();io.bytes['new.class']+=b'changed'
        with self.assertRaises(ValueError):self.run_partition(io,c,[new])
    def test_wrong_qualification_Classfile_rejected(self):
        io,c,new,old=fixture();io.values['next-Source']['class_file']={}
        with self.assertRaises(ValueError):self.run_partition(io,c,[new])
    def test_wrong_qualification_parent_rejected(self):
        io,c,new,old=fixture();io.values['next-Source']['parent_build']={}
        with self.assertRaises(ValueError):self.run_partition(io,c,[new])
    def test_wrong_qualification_shape_rejected(self):
        io,c,new,old=fixture();io.values['next-Source']['entry_shape']={}
        with self.assertRaises(ValueError):self.run_partition(io,c,[new])

if __name__=='__main__':unittest.main()
