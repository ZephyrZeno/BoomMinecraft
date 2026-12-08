"""Replay one-call support and Context sources; reject damaged compiler carriers."""
from pathlib import Path
import argparse,copy,importlib.util,json
ROOT=Path(__file__).resolve().parents[1]
def load(name,file):
    s=importlib.util.spec_from_file_location(name,ROOT/'scripts'/file);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
S=load('projection_support_test_API','derived-lambdaform-reference-projection-support-source.py');X=load('projection_Context_test_API','derived-lambdaform-reference-composition-context-source.py');F=S.F

def run(args):
    inputs=[]
    def read(ref):
        F.A.checked(ref)
        if ref not in inputs:inputs.append(ref)
        return json.loads(Path(ref['path']).read_bytes())
    nsref=F.A.artifact(args.namespace);ns=read(nsref);carrierref=F.A.artifact(args.compiler_slots);carrier=read(carrierref);supportref=F.A.artifact(args.support_source);support=read(supportref);coderef=F.A.artifact(args.code_source);code=read(coderef);prefix=read(ns['base_prefix'])
    assert carrier['namespace']==support['namespace']==code['namespace']==nsref
    with F.C.S.base_scope(Path(prefix['base']['batch']),Path(prefix['base']['plan'])):
        sources=F.C.Sources(Path(prefix['base']['batch']),Path(prefix['base']['plan']));result=S.assembly(sources,ns,carrier,ns['definition_source'],support['source_epoch'],support['namespace_token'],support['root_span']['symbol'])
        assert result.pop('assembly').encode()==F.A.checked(support['assembly']).read_bytes()and all(result[k]==support[k]for k in result)
        parts=[]
        for slot in carrier['slots']:
            text,inverse=X.project(F.A.checked(slot['assembly']).read_text(encoding='utf8'),slot);assert inverse['complete_original_Source_inverse']and inverse['new_external_helpers']==[]
            assert text.count('    call '+slot['call_sites'][0]['label']+'\n')==1;parts.append(text);inputs.append(slot['assembly'])
        assert F.A.checked(code['assembly']).read_text(encoding='utf8').split('.code\n',1)[1]=='\n'.join(parts)+'\nEND\n'
        rejected=[]
        def reject(label,mutate):
            bad=copy.deepcopy(carrier);mutate(bad['slots'][0])
            try:S.validate(sources,ns,bad,ns['definition_source'])
            except ValueError:rejected.append(label);return
            raise AssertionError('Accepted '+label)
        def field(slot):return next(b for b in slot['bindings']if b['kind']=='InstanceField')
        def map_(slot,pc):return next(r for r in slot['methods'][0]['reference_maps']if r['pc']==pc)
        for label,mutate in[
            ('wrong field offset',lambda s:field(s).update(offset=0)),('wrong field width',lambda s:field(s).update(storage_bytes=4)),
            ('wrong field identity',lambda s:field(s).update(field_id=1)),('wrong field row',lambda s:field(s).update(metadata_pointer='/rows/99')),
            ('original call erased',lambda s:s['call_sites'][0]['occurrences'].clear()),('original PC changed',lambda s:s['call_sites'][0]['occurrences'][0].update(PC=12)),
            ('dropped input lost as declared GC root',lambda s:map_(s,0).update(local_slots=[0,2])),('saved handle root erased',lambda s:map_(s,13).update(local_slots=[0,1,2])),
            ('call operand root erased',lambda s:map_(s,13).update(operand_values=[0])),('returned Object root erased',lambda s:map_(s,16).update(operand_values=[])),
            ('invokeBasic mode changed',lambda s:s['call_sites'][0].update(mode=1)),('implicit receiver erased',lambda s:s['call_sites'][0].update(raw_argument_count=1)),
            ('Code0 declaration changed',lambda s:s['call_sites'][0].update(original_declaration_uid=46744)),('return type changed',lambda s:s['call_sites'][0].update(return_type_id=109940)),
            ('initializer Code changed',lambda s:s['methods'][1].update(code_sha256='0'*64)),('original instruction erased',lambda s:s['methods'][0]['original_PC_sequence'].pop())]:reject(label,mutate)
    inputs += [ns['definition_source'],support['assembly'],code['assembly'],F.A.artifact(__file__),F.A.artifact(S.__file__),F.A.artifact(X.__file__)]
    for ref in inputs:F.A.checked(ref)
    out=args.output.resolve();assert out.is_relative_to(ROOT/'.boom')and not out.exists();out.mkdir(parents=True);path=out/'verification.json'
    path.write_text(json.dumps(dict(verified=True,namespace=nsref,compiler_slots=carrierref,support_source=supportref,code_source=coderef,whole_support_and_Context_producers_replayed=True,one_original_call_retained=True,rejected=rejected,inputs=inputs,inputs_before_after_equal=True,Native_executed=False,full_game_ready=False),indent=2)+'\n',encoding='utf8')
    print(json.dumps(dict(verified=True,rejections=len(rejected),receipt=F.A.artifact(path))),flush=True)

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in('namespace','compiler-slots','support-source','code-source','output'):parser.add_argument('--'+name,type=Path,required=True)
    run(parser.parse_args())
