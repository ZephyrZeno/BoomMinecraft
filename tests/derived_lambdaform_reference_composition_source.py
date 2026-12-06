"""Check original LF composition semantics and reject local/domain corruption."""
from pathlib import Path
import argparse,copy,importlib.util,json
ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('reference_composition_test_API',ROOT/'scripts/derived-lambdaform-reference-composition-source.py')
F=importlib.util.module_from_spec(spec);spec.loader.exec_module(F)
A=F.A

def run(args):
    source_ref=A.artifact(args.source);source=F.N.read(source_ref)
    proof=F.N.read(source['definition_source']);ns=F.N.read(source['namespace']);prefix=F.N.read(ns['base_prefix'])
    capture_ref=source['capture'];request=F.N.read(capture_ref);blob=A.checked(request['classfile']).read_bytes();raw=F.C.I.Source(blob)
    shape=F.entry_shape(raw);assert shape==proof['entry_shape']and shape['invoke_PCs']==[15,31]and shape['return_PC']==34
    assert [f['name']for f in shape['fields']]==['argL1','argL0']
    assert len(proof['field_bindings'])==2 and all(r['reference']and r['storage_bytes']==8 for r in proof['field_bindings'])
    assert len({r['field_id']for r in proof['field_bindings']})==2 and len({r['offset']for r in proof['field_bindings']})==2
    out=args.output.resolve();assert out.is_relative_to(ROOT/'.boom')and not out.exists();out.mkdir(parents=True)
    rejected=[]
    def reject(label,call):
        try:call()
        except ValueError:rejected.append(label);return
        raise AssertionError('Accepted '+label)
    code=raw.code(raw.methods[0])['bytes'];assert blob.count(code)==1;start=blob.index(code)
    def changed(at,value):
        altered=blob[:start+at]+bytes(value)+blob[start+at+len(value):]
        return F.C.I.Source(altered)
    for label,at,value in[
        ('first input changed',0,[43]),('bound object local overwritten incorrectly',5,[76]),
        ('first field result stored in wrong local',9,[78]),('first call changed to static',15,[184]),
        ('intermediate result read from wrong local',30,[44]),('second reference call erased',31,[0]),
        ('Object result changed to int',34,[172]),('second receiver saved in wrong local',24,[3]),
        ('both stages use the same field',22,[16]),('intermediate cast changed to bound holder',13,[12])]:
        reject(label,lambda at=at,value=value:F.entry_shape(changed(at,value)))
    with F.C.S.base_scope(Path(prefix['base']['batch']),Path(prefix['base']['plan'])):
        sources=F.C.Sources(Path(prefix['base']['batch']),Path(prefix['base']['plan']))
        assert F.qualify(sources,source['actual_parent'],capture_ref)==proof
        reject('different actual parent',lambda:F.qualify(sources,dict(source['actual_parent'],path=source['actual_parent']['path']+'-changed'),capture_ref))
        mutations=[('truncated captured interval',lambda r:r.update(length=r['length']-1)),
            ('nonzero source offset',lambda r:r.update(offset=1)),('wrong definition flags',lambda r:r.update(definition_flags=7)),
            ('skipped original initializer',lambda r:r.update(initialize=0)),
            ('wrong lookup Class',lambda r:r['lookup_class'].update(represented_type_id=4591)),
            ('different runtime loader',lambda r:r['lookup_class'].update(loader_index=1)),
            ('null ClassData',lambda r:r['class_data'].update(oop=0)),
            ('wrong ClassData type',lambda r:r['class_data'].update(type_id=4591)),
            ('nonnull protection domain',lambda r:r['protection_domain'].update(oop=16))]
        for index,(label,mutate)in enumerate(mutations):
            value=copy.deepcopy(request);mutate(value);path=out/('invalid-request-'+str(index)+'.json')
            path.write_text(json.dumps(value),encoding='utf8');ref=A.artifact(path)
            reject(label,lambda ref=ref:F.qualify(sources,source['actual_parent'],ref))
        class Proxy:
            def __init__(self,mutate):self.mutate=mutate
            def __getattr__(self,name):return getattr(sources,name)
            def raw(self,cls):
                value=sources.raw(cls)
                if cls['id']==proof['original_field_holder']['id']:
                    value=copy.deepcopy(value);self.mutate(value)
                return value
        slot=proof['field_bindings'][0]['declared_slot']
        for label,mutate in[
            ('mutable holder',lambda r:setattr(r,'access',r.access&~16)),
            ('mutable original field',lambda r:r.fields[slot].update(access=r.fields[slot]['access']&~16)),
            ('private original field',lambda r:r.fields[slot].update(access=r.fields[slot]['access']|2))]:
            reject(label,lambda mutate=mutate:F.qualify(Proxy(mutate),source['actual_parent'],capture_ref))
    assert ns['all_slots'][-8:]==ns['slots']and [s['type_id']for s in ns['slots']]==list(range(116020,116028))
    assert ns['old_Class_Code_and_static_IDs_preserved']and ns['prior_HCD_records_exact']and ns['prior_ordinary_records_exact']
    inputs=[source_ref,source['definition_source'],source['namespace'],ns['base_prefix'],capture_ref,request['classfile'],A.artifact(__file__),A.artifact(F.__file__),*proof['inputs']]
    for ref in inputs:A.checked(ref)
    result=out/'verification.json';result.write_text(json.dumps(dict(verified=True,source=source_ref,definition_source=source['definition_source'],
        complete_original_program_and_field_order_replayed=True,two_reference_fields_exact=True,independent_mixed_namespace_suffix=True,
        rejected=rejected,inputs=inputs,inputs_before_after_equal=True,Native_or_JVM_executed=False,full_game_ready=False),indent=2)+'\n',encoding='utf8')
    print(json.dumps(dict(verified=True,refusals=len(rejected),receipt=A.artifact(result))),flush=True)

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source',type=Path,required=True);parser.add_argument('--output',type=Path,required=True)
    run(parser.parse_args())
