"""Replay original BMH dataflow and reject primitive/reference confusion."""
from pathlib import Path
import argparse,importlib.util,copy,json
ROOT=Path(__file__).resolve().parents[1]
s=importlib.util.spec_from_file_location('bound_source_tests',ROOT/'scripts/derived-lambdaform-bound-typed-source.py');F=importlib.util.module_from_spec(s);s.loader.exec_module(F)


def run(args):
    ref=F.A.artifact(args.preparation);prep=F.N.read(ref);ns=F.N.read(prep['namespace']);proof=F.N.read(prep['definition_source']);raw=F.C.I.Source(F.N.checked(proof['class_file']).read_bytes())
    shape=F.entry_shape(raw);assert shape==proof['entry_shape']and shape['parameter_descriptors']==[F.OBJECT,F.OBJECT,'I']and shape['entry_result_descriptor']=='V'
    assert shape['expected_reference_maps'][0]['local_slots']==[0,1]and shape['expected_reference_maps'][-2]['operand_values']==[0,1]
    cases=[dict(case='whole_original_typed_BMH',verified=True)]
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
    code=raw.code(raw.methods[0])['bytes'];assert code[13]==28 and code[-1]==177
    for label,body,local in[
        ('integer_temporary',code[:13]+bytes([28,54,5,21,5])+code[14:],5),
        ('reference_local_overwritten_by_int',code[:13]+bytes([28,60,27])+code[14:],1),
    ]:
        variant=F.entry_shape(CodeView(body,dict(max_locals=6)));assert variant['ordered_call_expressions']==shape['ordered_call_expressions']
        assert local not in next(r for r in variant['expected_reference_maps']if r['pc']==variant['invoke_PCs'][0])['local_slots'];cases.append(dict(case=label,verified=True))
    for label,body in[
        ('int loaded as Object',code[:13]+bytes([44])+code[14:]),
        ('Object loaded as int',code[:12]+bytes([27])+code[13:]),
        ('int stored as reference',code[:14]+bytes([76])+code[14:]),
        ('void returned as int',code[:-1]+bytes([172])),
        ('void returned as Object',code[:-1]+bytes([176])),
        ('extra Object at void return',code[:-1]+bytes([42,177])),
        ('unknown branch',bytes([167,0,3])),
        ('stack underflow',bytes([177])),
    ]:reject(label,lambda body=body:F.entry_shape(CodeView(body)))
    for label,patch in [('locals too short',dict(max_locals=2)),('stack too short',dict(max_stack=0)),
                        ('handler requires CFG',dict(handlers=[dict(start=0,end=1,target=1,catch_type=None)]))]:
        reject(label,lambda patch=patch:F.entry_shape(CodeView(patch=patch)))
    for primitive in 'ZBCSJFD':reject('nonexact primitive '+primitive,lambda primitive=primitive:F.signature('(Ljava/lang/Object;'+primitive+')V'))
    for descriptor in ['()V','(Ljava/lang/Object;)Q','(Ljava/lang/Object;)Vgarbage','('+'Ljava/lang/Object;'*32+')V']:
        reject('bad descriptor '+descriptor,lambda descriptor=descriptor:F.signature(descriptor))
    for result in(F.OBJECT,'I','V'):
        assert F.signature('(Ljava/lang/Object;I)'+result)==([F.OBJECT,'I'],result)
    assert F.signature('()V',allow_zero_user=True)==([],'V')
    reject('old MH int rule',lambda:F.BASE.entry_shape(raw))
    prefix=F.N.read(ns['base_prefix'])
    with F.C.S.base_scope(Path(prefix['base']['batch']),Path(prefix['base']['plan'])):
        sources=F.C.Sources(Path(prefix['base']['batch']),Path(prefix['base']['plan']))
        assert F.qualify(sources,prep['actual_parent'],prep['capture'])==proof
        assert F.reserve(sources,prep['actual_parent'],ns['old_namespace'],prep['capture'],prep['definition_source'],prep['metadata_view'],capacity=len(ns['slots']))==ns
    cases.append(dict(case='whole_parent_source_and_reservation_replay',verified=True))
    inputs=[ref,prep['namespace'],prep['definition_source'],prep['capture'],ns['old_namespace'],prep['metadata_view'],proof['class_file'],F.A.artifact(F.__file__),F.A.artifact(__file__),*proof['inputs']]
    for pin in inputs:F.A.checked(pin)
    out=args.output.resolve();assert out.is_relative_to(ROOT/'.boom')and not out.exists();out.mkdir(parents=True)
    file=out/'verification.json';file.write_text(json.dumps(dict(verified=True,case_count=len(cases),cases=cases,whole_source_and_mixed_ledger_replayed=True,
        exact_integer_arguments_and_GC_maps_checked=True,inputs=inputs,Native_or_JVM_executed=False,full_game_ready=False),indent=2)+'\n',encoding='utf8')
    print(json.dumps(dict(verified=True,cases=len(cases),proof=F.A.artifact(file))),flush=True)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--preparation',type=Path,required=True);parser.add_argument('--output',type=Path,required=True);run(parser.parse_args())
