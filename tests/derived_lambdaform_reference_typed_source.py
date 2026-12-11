"""Check complete MH Object-intermediate/int-input flow and source replay."""
from pathlib import Path
import argparse,importlib.util,copy,json
ROOT=Path(__file__).resolve().parents[1]
s=importlib.util.spec_from_file_location('reference_typed_source_tests',ROOT/'scripts/derived-lambdaform-reference-typed-source.py');F=importlib.util.module_from_spec(s);s.loader.exec_module(F)


def run(args):
    ref=F.A.artifact(args.preparation);prep=F.N.read(ref);ns=F.N.read(prep['namespace']);proof=F.N.read(prep['definition_source']);raw=F.C.I.Source(F.N.checked(proof['class_file']).read_bytes());shape=F.entry_shape(raw)
    assert shape==proof['entry_shape']and raw.name=='java/lang/invoke/LambdaForm$MH'and shape['parameter_descriptors']==[F.OBJECT,F.OBJECT,'I']and shape['entry_result_descriptor']=='V'
    assert len(shape['fields'])==len(shape['invoke_sites'])==2 and shape['invoke_sites'][0]['invocation_descriptor'].endswith(')Ljava/lang/Object;')and shape['invoke_sites'][1]['invocation_descriptor'].endswith(';I)V')
    effects=shape['ordered_call_expressions'];assert len(effects)==2 and effects[1]['arguments'][0]==effects[0]
    assert all(2 not in row['local_slots']for row in shape['expected_reference_maps'])
    callmap=next(row for row in shape['expected_reference_maps']if row['pc']==shape['invoke_PCs'][1]);assert callmap['operand_values']==[0,1]and 4 in callmap['local_slots']
    cases=[dict(case='complete_Object_intermediate_and_integer_input',verified=True)]
    def reject(label,body):
        try:body()
        except ValueError:cases.append(dict(case=label,rejected=True));return
        raise AssertionError('Accepted '+label)
    class CodeView:
        def __init__(self,body=None,patch=None):self.body,self.patch=body,patch or{}
        def __getattr__(self,key):return getattr(raw,key)
        def code(self,method):
            code=copy.deepcopy(raw.code(method))
            if method is raw.methods[0]:
                if self.body is not None:code['bytes']=self.body
                code.update(self.patch)
            return code
    code=raw.code(raw.methods[0])['bytes'];load=next(op for op in shape['program']if op['opcode']==28);pc=load['pc']
    for label,middle,local in [('integer_temporary',bytes([28,54,6,21,6]),6),('reference_local_overwritten_by_int',bytes([28,60,27]),1)]:
        variant=F.entry_shape(CodeView(code[:pc]+middle+code[load['next']:],dict(max_locals=7)))
        assert variant['ordered_call_expressions']==effects and local not in next(row for row in variant['expected_reference_maps']if row['pc']==variant['invoke_PCs'][-1])['local_slots'];cases.append(dict(case=label,verified=True))
    for label,body in[
        ('integer loaded as Object',code[:pc]+bytes([44])+code[load['next']:]),
        ('integer stored as reference',code[:pc]+bytes([28,76,43])+code[load['next']:]),
        ('void made Object return',code[:-1]+bytes([176])),('void made integer return',code[:-1]+bytes([172])),
        ('discarded Object operand',code[:-1]+bytes([42,177])),('unqualified branch',bytes([167,0,3])),
        ('missing dataflow',bytes([177])),
    ]:reject(label,lambda body=body:F.entry_shape(CodeView(body)))
    for label,patch in [('locals too short',dict(max_locals=2)),('stack too short',dict(max_stack=0)),('CFG handlers',dict(handlers=[dict(start=0,end=1,target=1,catch_type=None)]))]:
        reject(label,lambda patch=patch:F.entry_shape(CodeView(patch=patch)))
    for primitive in 'ZBCSJFD':reject('nonexact primitive '+primitive,lambda primitive=primitive:F.signature('(Ljava/lang/Object;'+primitive+')V'))
    for descriptor in ['()V','(Ljava/lang/Object;)Q','(Ljava/lang/Object;)Vgarbage','('+'Ljava/lang/Object;'*32+')V']:
        reject('bad signature '+descriptor,lambda descriptor=descriptor:F.signature(descriptor))
    prefix=F.N.read(ns['base_prefix'])
    with F.C.S.base_scope(Path(prefix['base']['batch']),Path(prefix['base']['plan'])):
        sources=F.C.Sources(Path(prefix['base']['batch']),Path(prefix['base']['plan']))
        assert F.qualify(sources,prep['actual_parent'],prep['capture'])==proof
        assert F.reserve(sources,prep['actual_parent'],ns['old_namespace'],prep['capture'],prep['definition_source'],prep['metadata_view'],capacity=len(ns['slots']))==ns
        reject('BMH qualifier remains BMH only',lambda:F.BASE.qualify(sources,prep['actual_parent'],prep['capture']))
    cases.append(dict(case='whole_source_and_mixed_namespace_replayed',verified=True))
    inputs=[ref,prep['namespace'],prep['definition_source'],prep['capture'],ns['old_namespace'],prep['metadata_view'],proof['class_file'],F.A.artifact(F.__file__),F.A.artifact(__file__),*proof['inputs']]
    for pin in inputs:F.A.checked(pin)
    out=args.output.resolve();assert out.is_relative_to(ROOT/'.boom')and not out.exists();out.mkdir(parents=True);file=out/'verification.json'
    file.write_text(json.dumps(dict(verified=True,case_count=len(cases),cases=cases,whole_source_and_mixed_ledger_replayed=True,Object_intermediate_and_exact_int_input_maps_checked=True,
        inputs=inputs,Native_or_JVM_executed=False,full_game_ready=False),indent=2)+'\n',encoding='utf8');print(json.dumps(dict(verified=True,cases=len(cases),proof=F.A.artifact(file))),flush=True)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--preparation',type=Path,required=True);parser.add_argument('--output',type=Path,required=True);run(parser.parse_args())
