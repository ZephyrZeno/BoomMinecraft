"""Replay original typed special flow without a fixed argument/local/PC layout."""
from pathlib import Path
import argparse,copy,importlib.util,json
ROOT=Path(__file__).resolve().parents[1]
s=importlib.util.spec_from_file_location('special_source_tests',ROOT/'scripts/derived-lambdaform-special-source.py');F=importlib.util.module_from_spec(s);s.loader.exec_module(F)


def run(args):
    sr=F.A.artifact(args.source);prep=F.N.read(sr);ns=F.N.read(prep['namespace']);proof=F.N.read(prep['definition_source']);blob=F.A.checked(proof['class_file']).read_bytes();raw=F.C.I.Source(blob);shape=F.entry_shape(raw);assert shape==proof['entry_shape']
    code=raw.code(raw.methods[0])['bytes'];cases=[];inputs=[sr,prep['namespace'],prep['definition_source'],proof['class_file'],F.A.artifact(__file__),F.A.artifact(F.__file__)]
    def good(label,condition):assert condition,label;cases.append(dict(case=label,verified=True))
    def reject(label,body):
        try:body()
        except ValueError:cases.append(dict(case=label,rejected=True));return
        raise AssertionError('Accepted '+label)
    class View:
        def __init__(self,body=None,patch=None,methods=None):self.body,self.patch,self.methods=body,patch or{},methods or raw.methods
        def __getattr__(self,key):return getattr(raw,key)
        def code(self,method):
            original=raw.methods[0]if method['name']=='invokeSpecial'else raw.methods[1];row=copy.deepcopy(raw.code(original))
            if method['name']=='invokeSpecial':
                if self.body is not None:row['bytes']=self.body
                row.update(self.patch)
            return row
    good('actual_I_and_reference_maps',shape['parameter_descriptors'][-1]=='I'and shape['input_reference_locals']==[0,1,2]and shape['expected_reference_maps'][-1]['operand_values']==[])
    stores=[op for op in shape['program']if op['opcode']==58];assert len(stores)==1;store=stores[0];oldlocal=store['operand']['Local'];member_load=next(op for op in shape['program']if op['opcode']==25 and op['operand']['Local']==oldlocal)
    changed=bytearray(code);changed[store['pc']+1]=5;changed[member_load['pc']+1]=5
    legal=F.entry_shape(View(bytes(changed),dict(max_locals=6)));good('MemberName_temporary_discovered',legal['ordered_call_expressions']==shape['ordered_call_expressions']and 5 in legal['expected_reference_maps'][-1]['local_slots'])
    iload=next(op for op in shape['program']if op['opcode']==29);changed=code[:iload['pc']]+bytes([29,59,26])+code[iload['next']:]
    legal=F.entry_shape(View(changed));good('integer_overwrites_previous_Object_local',legal['ordered_call_expressions']==shape['ordered_call_expressions']and 0 not in legal['expected_reference_maps'][-1]['local_slots'])
    changed=bytearray(code);loads=[op for op in shape['program']if op['opcode']in(43,44)];assert len(loads)==2
    changed[loads[0]['pc']],changed[loads[1]['pc']]=changed[loads[1]['pc']],changed[loads[0]['pc']]
    legal=F.entry_shape(View(bytes(changed)));good('receiver_argument_permutation_discovered',legal['ordered_call_expressions']!=shape['ordered_call_expressions'])
    for label,patch in [('insufficient locals',dict(max_locals=3)),('insufficient stack',dict(max_stack=0)),('handlers require CFG proof',dict(handlers=[dict(start=0,end=1,target=1,catch_type=None)]))]:reject(label,lambda patch=patch:F.entry_shape(View(patch=patch)))
    for label,at,values in [('I loaded as Object',iload['pc'],[45]),('void return relabeled I',shape['return_PC'],[172]),('void return relabeled Object',shape['return_PC'],[176]),('stack underflow',0,[75]),('unqualified branch',0,[167,0,3]),('control from unrelated input',member_load['pc'],[25,0])]:
        changed=code[:at]+bytes(values)+code[at+len(values):];reject(label,lambda changed=changed:F.entry_shape(View(changed)))
    for descriptor in ['(Ljava/lang/Object;Ljava/lang/Object;Z)V','(Ljava/lang/Object;Ljava/lang/Object;J)V','(Ljava/lang/Object;Ljava/lang/Object;F)V','(Ljava/lang/Object;Ljava/lang/Object;[D)V','(Ljava/lang/Object;Ljava/lang/Object;)Z','(Ljava/lang/Object;)V']:
        reject('outside exact special descriptor '+descriptor,lambda descriptor=descriptor:F.entry_parameters(descriptor))
    for old_path in args.regression_class:
        ref=F.A.artifact(old_path);previous=F.C.I.Source(F.A.checked(ref).read_bytes());old=F.entry_shape(previous);good('retained_actual_special_'+old['entry_result_descriptor'],bool(old['expected_reference_maps']));inputs.append(ref)
    prefix=F.N.read(ns['base_prefix'])
    with F.C.S.base_scope(Path(prefix['base']['batch']),Path(prefix['base']['plan'])):
        sources=F.C.Sources(Path(prefix['base']['batch']),Path(prefix['base']['plan']));assert F.qualify(sources,prep['actual_parent'],prep['capture'])==proof
        replay=F.reserve(sources,prep['actual_parent'],ns['old_namespace'],prep['capture'],prep['definition_source'],prep['metadata_view'],capacity=len(ns['slots']));good('complete_mixed_namespace_replay',replay==ns)
    before=F.N.read(ns['old_namespace']);good('all_prior_named_and_hidden_exact',ns['all_named_additions']==before['all_named_additions']and ns['all_slots'][:-len(ns['slots'])]==before['all_slots'])
    inputs += [ns['old_namespace'],ns['base_prefix'],prep['capture'],prep['metadata_view'],*proof['inputs']]
    for ref in inputs:F.A.checked(ref)
    out=args.output.resolve();assert out.is_relative_to(ROOT/'.boom')and not out.exists();out.mkdir(parents=True);target=out/'verification.json';target.write_text(json.dumps(dict(verified=True,case_count=len(cases),cases=cases,inputs=inputs,inputs_before_after_equal=True,Native_or_JVM_executed=False,full_game_ready=False),indent=2)+'\n',encoding='utf8')
    print(json.dumps(dict(verified=True,cases=len(cases),receipt=F.A.artifact(target))),flush=True)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--source',type=Path,required=True);parser.add_argument('--output',type=Path,required=True);parser.add_argument('--regression-class',type=Path,nargs='*',default=[]);run(parser.parse_args())
