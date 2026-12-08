"""Replay an actual projection Class and reject program/domain corruption."""
from pathlib import Path
import argparse,copy,importlib.util,json
ROOT=Path(__file__).resolve().parents[1]
s=importlib.util.spec_from_file_location('projection_source_test_API',ROOT/'scripts/derived-lambdaform-reference-projection-source.py');F=importlib.util.module_from_spec(s);s.loader.exec_module(F);A=F.A

def run(args):
    ref=A.artifact(args.source);source=F.N.read(ref);ns=F.N.read(source['namespace']);proof=F.N.read(source['definition_source']);prefix=F.N.read(ns['base_prefix']);capture_ref=source['capture'];request=F.N.read(capture_ref);blob=A.checked(request['classfile']).read_bytes();raw=F.C.I.Source(blob)
    assert F.entry_shape(raw)==proof['entry_shape']and proof['entry_shape']['invoke_PCs']==[13]and proof['entry_shape']['return_PC']==16
    field,=proof['field_bindings'];assert field['reference']and field['storage_bytes']==8 and field['field_id']==28433 and field['holder']==4874 and field['offset']==32
    out=args.output.resolve();assert out.is_relative_to(ROOT/'.boom')and not out.exists();out.mkdir(parents=True);rejected=[]
    def reject(label,call):
        try:call()
        except ValueError:rejected.append(label);return
        raise AssertionError('Accepted '+label)
    code=raw.code(raw.methods[0])['bytes'];assert blob.count(code)==1;start=blob.index(code)
    def changed(at,value):return F.C.I.Source(blob[:start+at]+bytes(value)+blob[start+at+len(value):])
    for label,at,value in[
        ('receiver changed to dropped input',0,[43]),('saved handle overwrites input',7,[77]),
        ('saved handle local changed',8,[43]),('forwarded input changed to dropped input',12,[43]),
        ('wrong receiver cast',3,[18]),('wrong handle cast',11,[12]),
        ('field read erased',4,[0]),('field CP replaced with Class',6,[12]),
        ('invokeBasic changed to static',13,[184]),('Object result changed to int',16,[172]),
        ('reference call erased',13,[0])]:reject(label,lambda at=at,value=value:F.entry_shape(changed(at,value)))
    altered=copy.deepcopy(raw);altered.methods[0]['descriptor']='(Ljava/lang/Object;Ljava/lang/Object;)Ljava/lang/Object;'
    reject('dropped declared parameter erased',lambda:F.entry_shape(altered))
    with F.C.S.base_scope(Path(prefix['base']['batch']),Path(prefix['base']['plan'])):
        sources=F.C.Sources(Path(prefix['base']['batch']),Path(prefix['base']['plan']));assert F.qualify(sources,source['actual_parent'],capture_ref)==proof
        reject('different actual image',lambda:F.qualify(sources,dict(source['actual_parent'],path=source['actual_parent']['path']+'-changed'),capture_ref))
        mutations=[('truncated interval',lambda r:r.update(length=r['length']-1)),('nonzero offset',lambda r:r.update(offset=1)),
                   ('wrong hidden flags',lambda r:r.update(definition_flags=7)),('skipped initializer',lambda r:r.update(initialize=0)),
                   ('wrong lookup',lambda r:r['lookup_class'].update(represented_type_id=4591)),('wrong loader',lambda r:r['lookup_class'].update(loader_index=2)),
                   ('wrong module',lambda r:r['lookup_class'].update(module_index=66)),('null ClassData',lambda r:r['class_data'].update(oop=0)),
                   ('wrong ClassData type',lambda r:r['class_data'].update(type_id=4591)),('nonnull protection domain',lambda r:r['protection_domain'].update(oop=16))]
        for i,(label,mutate)in enumerate(mutations):
            value=copy.deepcopy(request);mutate(value);path=out/f'invalid-request-{i}.json';path.write_text(json.dumps(value),encoding='utf8');bad=A.artifact(path)
            reject(label,lambda bad=bad:F.qualify(sources,source['actual_parent'],bad))
        class Proxy:
            def __init__(self,mutate):self.mutate=mutate
            def __getattr__(self,name):return getattr(sources,name)
            def raw(self,cls):
                value=sources.raw(cls)
                if cls['id']==proof['original_field_holder']['id']:value=copy.deepcopy(value);self.mutate(value)
                return value
        slot=field['declared_slot']
        for label,mutate in[('mutable holder',lambda r:setattr(r,'access',r.access&~16)),('mutable field',lambda r:r.fields[slot].update(access=r.fields[slot]['access']&~16)),('private field',lambda r:r.fields[slot].update(access=r.fields[slot]['access']|2))]:
            reject(label,lambda mutate=mutate:F.qualify(Proxy(mutate),source['actual_parent'],capture_ref))
        replay=F.reserve(sources,source['actual_parent'],ns['old_namespace'],capture_ref,source['definition_source'],source['metadata_view'],capacity=8);assert replay==ns
    hidden,ordinary=F.mixed_occupancy(ns);assert len(hidden)==344 and len(ns['all_named_additions'])==3 and ns['all_slots'][-8:]==ns['slots']and not ns['named_additions']
    reject('named Class lost from mixed suffix',lambda:F.mixed_occupancy(dict(ns,all_named_additions=ns['all_named_additions'][:-1])))
    reject('ordinary named Class counted as hidden slot',lambda:F.mixed_occupancy(dict(ns,all_slots=hidden+[ns['all_named_additions'][0]])))
    first=dict(hidden[0],source_sha256='0'*64);reject('hidden template provenance changed',lambda:F.mixed_occupancy(dict(ns,all_slots=[first]+hidden[1:])))
    assert [r['type_id']for r in ns['slots']]==list(range(116051,116059))
    inputs=[ref,source['definition_source'],source['namespace'],ns['old_namespace'],source['metadata_view'],ns['base_prefix'],capture_ref,request['classfile'],A.artifact(__file__),A.artifact(F.__file__),*proof['inputs']]
    for pin in inputs:A.checked(pin)
    receipt=out/'verification.json';receipt.write_text(json.dumps(dict(verified=True,source=ref,complete_original_program_replayed=True,exact_forwarded_and_dropped_inputs=True,original_final_field_preserved=True,all_named_Classes_retained_separately=True,complete_mixed_namespace_replay_equal=True,rejected=rejected,inputs=inputs,inputs_before_after_equal=True,Native_or_JVM_executed=False,full_game_ready=False),indent=2)+'\n',encoding='utf8')
    print(json.dumps(dict(verified=True,rejections=len(rejected),receipt=A.artifact(receipt))),flush=True)

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source',type=Path,required=True);parser.add_argument('--output',type=Path,required=True);run(parser.parse_args())
