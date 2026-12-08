"""Reject hidden-domain and raw-method drift before runtime metadata emission."""
from pathlib import Path
import argparse,copy,importlib.util,json
ROOT=Path(__file__).resolve().parents[1]
def load(name,file):
    s=importlib.util.spec_from_file_location(name,ROOT/'scripts'/file);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
D=load('hidden_after_named_runtime_tests','derived-hidden-after-named-runtime-source.py');F=load('hidden_after_named_contract_tests','derived-lambdaform-reference-projection-source.py')

def run(args):
    A=F.A;ref=A.artifact(args.source);source=F.N.read(ref);ns=F.N.read(source['namespace']);old=F.N.read(ns['old_namespace']);prefix=F.N.read(ns['base_prefix']);summary=F.N.read(prefix['base']['batch_summary']);view=F.N.read(source['metadata_view']);metadata=F.N.read(view['metadata_candidate']);units={u['role']:u for u in metadata['units']};runtime_ref=A.artifact(args.runtime_source);runtime=F.N.read(runtime_ref)
    assert len(runtime['units'])==19 and runtime['all_original_PROCs_exact']and runtime['all_three_named_Classes_retained']and runtime['namespace']==source['namespace']
    out=args.output.resolve();assert out.is_relative_to(ROOT/'.boom')and not out.exists();out.mkdir(parents=True);rejected=[]
    with F.C.S.base_scope(Path(prefix['base']['batch']),Path(prefix['base']['plan'])):
        sources=F.C.Sources(Path(prefix['base']['batch']),Path(prefix['base']['plan']))
        def reject(label,bad):
            try:D.project_units(sources,summary,prefix,old,bad,units)
            except ValueError:rejected.append(label);return
            raise AssertionError('Accepted '+label)
        for key,value in [('flags',7),('initialize',0),('lookup_type',4591),('definition_profile','ordinary-generated-named-Class-v1')]:reject('wrong '+key,dict(ns,**{key:value}))
        reject('retained named Class erased',dict(ns,all_named_additions=ns['all_named_additions'][:-1]))
        reject('retained ordinary lineage erased',dict(ns,all_normal_additions=ns['all_normal_additions'][:-1]))
        def changed(mutate):
            slot=copy.deepcopy(ns['slots'][0]);mutate(slot);slots=[slot]+ns['slots'][1:];return dict(ns,slots=slots,all_slots=old['all_slots']+slots)
        for label,mutate in[
            ('raw Code hash changed',lambda s:s['methods'][0].update(code_sha256='0'*64)),
            ('raw Code length changed',lambda s:s['methods'][0].update(code_length=18)),
            ('VM frame flags changed',lambda s:s['methods'][0].update(frame_flags=s['methods'][0]['frame_flags']^8)),
            ('ClassData field renamed',lambda s:s['static_field'].update(name='_X_0')),
            ('Object parent replaced',lambda s:s['class_mirror'].update(superclass=5222)),
            ('hidden runtime name changed',lambda s:s.update(runtime_class_name='java.lang.invoke.Other/0x'+format(s['type_id'],'016x'))),
            ('declared entry descriptor changed',lambda s:s['methods'][0].update(descriptor='(Ljava/lang/Object;)Ljava/lang/Object;')),
            ('initializer original Code changed',lambda s:s['methods'][1].update(code_sha256='f'*64))]:reject(label,changed(mutate))
    assert len(rejected)==14
    inputs=[ref,runtime_ref,source['namespace'],ns['old_namespace'],ns['base_prefix'],prefix['base']['batch_summary'],source['metadata_view'],view['metadata_candidate'],A.artifact(__file__),A.artifact(D.__file__),A.artifact(F.__file__),*runtime['inputs']]
    for pin in inputs:A.checked(pin)
    receipt=out/'verification.json';receipt.write_text(json.dumps(dict(verified=True,namespace=source['namespace'],runtime_source=runtime_ref,retained_named_Class_count=3,rejected=rejected,original_Code_VM_flags_and_domain_checks_preserved=True,inputs=inputs,inputs_before_after_equal=True,Native_executed=False,full_game_ready=False),indent=2)+'\n',encoding='utf8')
    print(json.dumps(dict(verified=True,rejections=len(rejected),receipt=A.artifact(receipt))),flush=True)

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in('source','runtime-source','output'):parser.add_argument('--'+name,type=Path,required=True)
    run(parser.parse_args())
