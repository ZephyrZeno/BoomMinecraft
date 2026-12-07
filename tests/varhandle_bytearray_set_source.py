"""Replay original SET declarations/Code and reject altered site contracts."""
from pathlib import Path
import argparse,importlib.util,json,copy
ROOT=Path(__file__).resolve().parents[1]
def load(name,path):
    s=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
F=load('SET_source_test_API',ROOT/'scripts/varhandle-bytearray-set-source.py');A=F.A
def read(r):return json.loads(A.checked(r).read_bytes())
def run(args):
    out=args.output.resolve();assert out.is_relative_to(ROOT/'.boom');out.mkdir();sr=A.artifact(args.source);source=read(sr);qr=source['qualification'];proof=read(qr);modelref=source['current_SET_model'];model=read(modelref);summaryref=A.artifact(args.batch_summary);summary=read(summaryref);selection=read(source['original_cached_frontend_closure']);caller,holder=proof['caller'],proof['holder'];blob,backing=A.original_class(summary,caller);hblob,refs=A.original_class(summary,holder);backing+=refs;rows,decl=F.sites(caller,blob,holder,hblob,selection);assert decl==proof['declaration'];types=model['canonical_types'];expected=[dict(r,value_type=types[r['value_descriptor']],result_type=types['V'])for r in rows];assert model['sites']==expected and len(expected)==2 and sum(len(r['occurrences'])for r in expected)==6
    classes={r['Class']['id']:r['Class']for r in proof['original_receiver_classes']};families=[]
    for previous in model['receiver_GET_model']['families']:
        host=classes[previous['runtime_class']];data,refs=A.original_class(summary,host);backing+=refs;families.append(F.family(host,data,previous,selection))
    assert families==model['families'];fragment=A.checked(A.artifact(F.KERNEL)).read_text(encoding='utf8');rendered=F.render(model,fragment);units={u['role']:u for u in source['units']};assert rendered['sites']==A.checked(units['varhandle-bytearray-plain-set-sites']['assembly']).read_text(encoding='utf8')and rendered['service']==A.checked(units['varhandle-bytearray-plain-set-service']['assembly']).read_text(encoding='utf8');rejected=[]
    def refuse(name,call):
        try:call()
        except(ValueError,KeyError):rejected.append(name)
        else:raise AssertionError('Accepted '+name)
    def mutate(name,edit):
        bad=copy.deepcopy(model);edit(bad);refuse(name,lambda:F.render(bad,fragment))
    mutate('GET access mode',lambda m:m['sites'][0].update(operation='get',access_mode='GET'))
    mutate('volatile SET access mode',lambda m:m['sites'][0].update(access_mode='SET_VOLATILE'))
    mutate('acquire write',lambda m:m['sites'][0].update(access_type='GET_ACQUIRE'))
    mutate('wrong bridge operation',lambda m:m['sites'][0].update(bridge_operation=1))
    mutate('nonvoid call descriptor',lambda m:m['sites'][0].update(callsite_descriptor='([BII)I'))
    mutate('nonvoid return type',lambda m:m['sites'][0].update(result_type=m['int_type']))
    mutate('GET argv width',lambda m:m['sites'][0].update(argv_slots=3))
    mutate('long Java slots confused with compact argv',lambda m:m['sites'][1].update(argv_slots=5))
    mutate('trailing primitive omitted',lambda m:m['sites'][0].update(argument_descriptors=['[B','I']))
    mutate('J value bound to I',lambda m:m['sites'][1].update(value_type=m['int_type']))
    mutate('site wire changed',lambda m:m['sites'][0].update(value_wire=4))
    mutate('duplicate source site',lambda m:m['sites'].append(copy.deepcopy(m['sites'][0])))
    mutate('foreign CP label',lambda m:m['sites'][0].update(label='boom_batch_call_1_1_182'))
    mutate('zero CP',lambda m:m['sites'][0].update(constant=0))
    mutate('noninteger source epoch',lambda m:m.update(source_epoch=True))
    mutate('wrong void identity',lambda m:m.update(void_type=m['int_type']))
    mutate('incomplete primitive sorts',lambda m:m['canonical_types'].pop('V'))
    mutate('missing receiver family',lambda m:m['families'].pop())
    mutate('GET target as SET target',lambda m:m['families'][0].update(original_setter=copy.deepcopy(m['families'][0]['receiver_GET_family']['original_target'])))
    mutate('native declaration as Java target',lambda m:m['families'][0].update(original_setter=copy.deepcopy(decl['native_declaration'])))
    mutate('changed source entry',lambda m:m['families'][0].update(normal_entry='boom_m1'))
    mutate('changed exact field mapper',lambda m:m['families'][0].update(exact_field_address='boom_field_map1'))
    mutate('aligned-only substitution',lambda m:m['families'][0].update(no_alignment_rejection_for_plain_set=False))
    mutate('wrong source width',lambda m:m['families'][0].update(width_bytes=8))
    refuse('different production kernel',lambda:F.render(model,fragment+'; changed\n'))
    altered=bytearray(blob);altered[-1]^=1;refuse('changed original caller bytes',lambda:F.sites(caller,bytes(altered),holder,hblob,selection))
    foreign=copy.deepcopy(caller);foreign['origin']['loader']='application';refuse('foreign caller loader',lambda:F.sites(foreign,blob,holder,hblob,selection))
    altered=bytearray(hblob);altered[-1]^=1;refuse('changed signature-polymorphic holder',lambda:F.sites(caller,blob,holder,bytes(altered),selection))
    removed=copy.deepcopy(selection);removed['selected_methods'].pop(str(expected[0]['occurrences'][0]['UID']));refuse('unselected original caller',lambda:F.sites(caller,blob,holder,hblob,removed))
    host=classes[families[0]['runtime_class']];data,_=A.original_class(summary,host);removed=copy.deepcopy(selection);removed['selected_methods'].pop(str(families[0]['original_setter']['UID']));refuse('unselected original setter',lambda:F.family(host,data,model['receiver_GET_model']['families'][0],removed))
    inputs=[sr,qr,modelref,summaryref,A.artifact(__file__),A.artifact(F.__file__),A.artifact(F.KERNEL),*backing,*source['inputs']]
    for r in inputs:A.checked(r)
    value=dict(verified=True,Source=sr,current_SET_model=modelref,original_sites=2,original_Code_occurrences=6,original_setter_families=6,whole_original_Source_replayed=True,rejected=rejected,inputs=inputs,inputs_before_after_equal=True,Native_executed=False,full_game_ready=False);path=out/'verification.json';path.write_text(json.dumps(value,indent=2)+'\n',encoding='utf8');print(json.dumps(dict(verified=True,evidence=A.artifact(path),rejected=len(rejected))),flush=True)
if __name__=='__main__':
    p=argparse.ArgumentParser()
    for n in('source','batch-summary','output'):p.add_argument('--'+n,type=Path,required=True)
    run(p.parse_args())
