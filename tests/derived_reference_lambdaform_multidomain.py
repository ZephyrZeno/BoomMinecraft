"""Portable multidomain dataflow/binding tests, not vanilla execution evidence."""
from pathlib import Path
import copy,importlib.util,json,tempfile,unittest
ROOT=Path(__file__).resolve().parents[1]
def load(name,path):
    s=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
S=load('multidomain_portable_support',ROOT/'scripts/derived-reference-lambdaform-multidomain-support-source.py');F=S.F
OBJECT='Ljava/lang/Object;'

class Program:
    def __init__(self,parameters,domains,arities=None):
        self.arities=arities or {4:1,6:2,7:1}
        self.cp=[None,(7,'holder'),(7,'handle'),(9,'field0'),(10,'invokeA'),(9,'field1'),(10,'invokeB'),(10,'invokeC')]
        self.methods=[dict(name='invoke',descriptor='('+OBJECT*parameters+')'+OBJECT,access=8)]
        code=bytearray([42,192,0,1,75]);self.calls=[]
        for index,constant in enumerate(domains):
            code.extend([42,180,0,3 if index%2==0 else 5,192,0,2])
            for arg in range(self.arities[constant]):code.extend([25,parameters+index-1 if index and not arg else parameters-1])
            self.calls.append((constant,len(code)));code.extend([182,0,constant,58,parameters+index])
        code.extend([25,parameters+len(domains)-1,176]);self.body=dict(bytes=bytes(code),max_stack=1+max(self.arities.values()),max_locals=parameters+len(domains),handlers=[])
    def code(self,method):return self.body
    def class_name(self,index):return {1:'java/lang/invoke/BoundMethodHandle$Species_LL',2:'java/lang/invoke/MethodHandle'}[index]
    def member(self,index):
        if index in self.arities:return dict(owner='java/lang/invoke/MethodHandle',name='invokeBasic',descriptor='('+OBJECT*self.arities[index]+')'+OBJECT,interface=False)
        return dict(owner=self.class_name(1),name='argL'+str(int(index==5)),descriptor=OBJECT)

class MultidomainTests(unittest.TestCase):
    def test_independent_domains_with_variable_arguments_and_repeated_CP(self):
        for parameters in(2,4,8,31):
            for domains in([4,6],[6,4],[4,6,4],[4,7],[4,6,7,6,4]):
                with self.subTest(parameters=parameters,domains=domains):
                    raw=Program(parameters,domains);shape=F.entry_shape(raw);sites=shape['invoke_sites'];maps={r['pc']:r for r in shape['expected_reference_maps']}
                    self.assertEqual(shape['invoke_PCs'],[pc for cp,pc in raw.calls]);self.assertEqual([r['constant']for r in sites],list(dict.fromkeys(domains)))
                    for site in sites:
                        self.assertEqual(F.object_parameters(site['invocation_descriptor']),raw.arities[site['constant']]);self.assertEqual(site['invoke_PCs'],[pc for cp,pc in raw.calls if cp==site['constant']])
                    for index,(cp,pc)in enumerate(raw.calls):
                        self.assertEqual(maps[pc]['operand_values'],list(range(raw.arities[cp]+1)));self.assertEqual(maps[pc]['local_slots'],list(range(parameters+index)))
                    self.assertEqual(shape['used_parameter_locals'],[0,parameters-1]);self.assertNotIn('invoke_constant',shape)
                    expression=shape['result_expression']
                    for cp in reversed(domains[1:]):
                        self.assertEqual(expression['invoke_constant'],cp);self.assertEqual(len(expression['arguments']),raw.arities[cp]);expression=expression['arguments'][0]
                    self.assertEqual(expression['invoke_constant'],domains[0]);self.assertEqual(expression['arguments'][0],dict(parameter=parameters-1))

    def test_same_descriptor_does_not_collapse_CP_domains(self):
        shape=F.entry_shape(Program(4,[4,7,4]));self.assertEqual(len(shape['invoke_sites']),2)
        self.assertEqual(shape['invoke_sites'][0]['invocation_descriptor'],shape['invoke_sites'][1]['invocation_descriptor'])
        self.assertEqual([len(r['invoke_PCs'])for r in shape['invoke_sites']],[2,1])

    def test_legacy_single_domain_is_unchanged(self):
        raw=Program(4,[4,4]);old=F.BASE.entry_shape(raw);new=F.entry_shape(raw)
        self.assertEqual(new['invoke_sites'],[dict(constant=old['invoke_constant'],invocation_descriptor=old['invocation_descriptor'],invoke_PCs=old['invoke_PCs'])])
        for key in old.keys()-{'invoke_constant','invocation_descriptor'}:self.assertEqual(old[key],new[key])
        with self.assertRaises(ValueError):F.BASE.entry_shape(Program(4,[4,6]))

    def test_unsupported_domains_and_incomplete_program_are_rejected(self):
        for change in(lambda r:r.body.update(handlers=[dict(start=0,end=1,target=1)]),lambda r:r.body.update(max_stack=1),lambda r:r.body.update(bytes=b'\x03'+r.body['bytes']),lambda r:r.cp.__setitem__(6,(9,'wrong-tag')),lambda r:r.methods[0].update(descriptor='(I)'+OBJECT)):
            raw=Program(4,[4,6]);change(raw)
            with self.assertRaises(ValueError):F.entry_shape(raw)

    def test_binding_domains_cannot_be_coalesced_swapped_or_partially_covered(self):
        shape=F.entry_shape(Program(4,[4,6,4,7]));typ=123;origin=dict(path='source-contract');declaration=dict(holder=4941,declared_slot=4,declaration_uid=46746)
        with tempfile.TemporaryDirectory(prefix='multidomain-portable-',dir=ROOT/'.boom')as folder:
            slot=dict(definition=dict(runtime_type_id=typ),bindings=[],call_sites=[])
            for row in shape['invoke_sites']:
                constant=row['constant'];argc=F.object_parameters(row['invocation_descriptor']);label=f'boom_derived_basic_{typ}_{constant}'
                proof=dict(declaration_uid=46746,invocation_descriptor=row['invocation_descriptor'],source_opcode=182,source_callsite_mode=2,label=label,original_declaration=declaration,original_source=origin,source_PC_occurrences=row['invoke_PCs'])
                path=Path(folder)/f'{constant}.json';path.write_text(json.dumps(proof),encoding='utf8');pin=F.A.artifact(path)
                slot['bindings'].append(dict(kind='SignaturePolymorphic',constant=constant,holder=4941,declared_slot=4,declaration_uid=46746,label=label,source_proof=pin))
                slot['call_sites'].append(dict(constant=constant,label=label,mode=2,source_opcode=182,user_parameter_type_ids=[4591]*argc,user_argument_count=argc,raw_parameter_type_ids=[4941]+[4591]*argc,raw_argument_count=argc+1,return_type_id=4591,caller_type_id=typ,original_declaration_uid=46746,invocation_descriptor=row['invocation_descriptor'],occurrences=[dict(method_ordinal=0,PC=pc,opcode=182)for pc in row['invoke_PCs']],entry_point='boom_mhn_invoke_exact_external'))
            S.validate_sites(slot,shape,origin,declaration)
            mutations=[lambda s:s['bindings'].pop(),lambda s:s['call_sites'].pop(),lambda s:s['bindings'].append(copy.deepcopy(s['bindings'][0])),lambda s:s['call_sites'][1].update(constant=4),lambda s:s['call_sites'][1].update(label=s['call_sites'][0]['label']),lambda s:s['call_sites'][1].update(invocation_descriptor=s['call_sites'][0]['invocation_descriptor']),lambda s:s['call_sites'][1].update(raw_argument_count=2),lambda s:s['call_sites'][1].update(user_parameter_type_ids=[4591]),lambda s:s['call_sites'][0]['occurrences'].pop(),lambda s:s['call_sites'][0]['occurrences'][0].update(PC=1),lambda s:s['bindings'][1].update(source_proof=s['bindings'][0]['source_proof']),lambda s:s['bindings'][0].update(declaration_uid=46744),lambda s:s['call_sites'][1].update(caller_type_id=124)]
            for index,mutate in enumerate(mutations):
                with self.subTest(mutation=index),self.assertRaises(ValueError):
                    bad=copy.deepcopy(slot);mutate(bad);S.validate_sites(bad,shape,origin,declaration)

if __name__=='__main__':unittest.main()
