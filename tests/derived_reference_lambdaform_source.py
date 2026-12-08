"""Replay reference dataflow without opcode/PC/parameter-position profiles."""
from pathlib import Path
import argparse,copy,importlib.util,json

ROOT=Path(__file__).resolve().parents[1]
s=importlib.util.spec_from_file_location('reference_dataflow_test_contract',ROOT/'scripts/derived-reference-lambdaform-source.py')
F=importlib.util.module_from_spec(s);s.loader.exec_module(F);A=F.A

def run(args):
    out=args.output.resolve();assert out.is_relative_to(ROOT/'.boom')and not out.exists();out.mkdir(parents=True)
    ref=A.artifact(args.source);source=F.N.read(ref);ns=F.N.read(source['namespace']);proof=F.N.read(source['definition_source'])
    prefix=F.N.read(ns['base_prefix']);capture_ref=source['capture'];request=F.N.read(capture_ref)
    blob=A.checked(request['classfile']).read_bytes();raw=F.C.I.Source(blob);shape=F.entry_shape(raw)
    assert shape==proof['entry_shape']and shape['fields']and shape['invoke_PCs']
    assert set(shape['used_parameter_locals']).isdisjoint(shape['dropped_parameter_locals'])
    assert sorted(shape['used_parameter_locals']+shape['dropped_parameter_locals'])==list(range(shape['parameter_count']))
    assert shape['return_PC']==shape['program'][-1]['pc']and shape['result_expression']
    regressions=[];inputs=[ref,source['definition_source'],source['namespace'],capture_ref,request['classfile'],A.artifact(__file__),A.artifact(F.__file__)]
    for path in args.regression_source:
        rr=A.artifact(path);previous=F.N.read(rr);pr=previous['capture'];capture=F.N.read(pr);br=capture['classfile'];oldraw=F.C.I.Source(A.checked(br).read_bytes());old=F.entry_shape(oldraw)
        # The same algorithm accepts earlier one-field projections and two-call
        # compositions, rather than requiring a new PC table for each Class.
        assert old['expected_reference_maps']and old['result_expression']
        regressions.append(dict(source=rr,Class=br,parameters=old['parameter_count'],fields=len(old['fields']),invocations=len(old['invoke_PCs']),used=old['used_parameter_locals'],dropped=old['dropped_parameter_locals']))
        inputs += [rr,pr,br]
    rejected=[]
    def reject(label,call):
        try:call()
        except ValueError:rejected.append(label);return
        raise AssertionError('Accepted '+label)
    code=raw.code(raw.methods[0])['bytes'];assert blob.count(code)==1;start=blob.index(code)
    def changed(at,value):return F.C.I.Source(blob[:start+at]+bytes(value)+blob[start+at+len(value):])
    # Changing a legal forwarded input is valid bytecode, not a template error:
    # it must change the discovered expression and cannot reuse the old proof.
    program=shape['program'];assigned=set();loads=[]
    for op in program:
        if op['opcode']in(58,75,76,77,78):assigned.add(op['operand']['Local'])
        elif op['opcode']in(25,42,43,44,45)and op['operand']['Local']not in assigned and 0<op['operand']['Local']<shape['parameter_count']:
            loads.append(op)
    forwarded=next(op for op in loads if op['operand']['Local']in shape['used_parameter_locals'])
    old_parameter=forwarded['operand']['Local'];new_parameter=next(iter(shape['dropped_parameter_locals']),0)
    at=forwarded['pc']+(1 if forwarded['opcode']==25 else 0)
    replacement=new_parameter if forwarded['opcode']==25 else 42+new_parameter
    assert 0<=replacement<=255 and(forwarded['opcode']==25 or new_parameter<4)
    legal=F.entry_shape(changed(at,[replacement]));assert legal!=shape and new_parameter in legal['used_parameter_locals']
    if sum(op['operand']['Local']==old_parameter for op in loads)==1:
        assert old_parameter not in legal['used_parameter_locals']and old_parameter in legal['dropped_parameter_locals']
    cast=next(op for op in program if op['opcode']==192);field=next(op for op in program if op['opcode']==180)
    invoke=next(op for op in program if op['opcode']==182)
    handle_cast=next(op for op in program if op['opcode']==192 and raw.class_name(op['operand']['Constant'])=='java/lang/invoke/MethodHandle')
    field_index=field['operand']['Constant'].to_bytes(2,'big');class_index=cast['operand']['Constant'].to_bytes(2,'big')
    for label,at,value in [
        ('uninitialized reference local',0,[25,250]),('stack underflow',0,[75]),
        ('cast CP has field tag',cast['pc']+1,field_index),('holder cast erased',cast['pc'],[0]),
        ('field CP has Class tag',field['pc']+1,class_index),('invoke CP has field tag',invoke['pc']+1,field_index),
        ('untyped invoke receiver',handle_cast['pc'],[0]),('static instead of original invoke',invoke['pc'],[184]),
        ('primitive return',shape['return_PC'],[172]),('unsupported branch',0,[167,0,3])]:
        reject(label,lambda at=at,value=value:F.entry_shape(changed(at,value)))
    altered=copy.deepcopy(raw);altered.methods[0]['descriptor']='(I)Ljava/lang/Object;'
    reject('primitive entry signature',lambda:F.entry_shape(altered))
    altered=copy.deepcopy(raw);altered.methods[0]['access']=1
    reject('instance entry',lambda:F.entry_shape(altered))
    class CodeProxy:
        def __init__(self,patch):self.patch=patch
        def __getattr__(self,key):return getattr(raw,key)
        def code(self,method):value=copy.deepcopy(raw.code(method));value.update(self.patch);return value
    for label,patch in [('insufficient locals',dict(max_locals=shape['parameter_count']-1)),('insufficient stack',dict(max_stack=0)),('exception handler needs CFG qualification',dict(handlers=[dict(start=0,end=1,target=1,catch_type=None)]))]:
        reject(label,lambda patch=patch:F.entry_shape(CodeProxy(patch)))
    with F.C.S.base_scope(Path(prefix['base']['batch']),Path(prefix['base']['plan'])):
        sources=F.C.Sources(Path(prefix['base']['batch']),Path(prefix['base']['plan']))
        assert F.qualify(sources,source['actual_parent'],capture_ref)==proof
        reject('different parent image',lambda:F.qualify(sources,dict(source['actual_parent'],path=source['actual_parent']['path']+'-changed'),capture_ref))
        mutations=[('truncated interval',lambda r:r.update(length=r['length']-1)),('nonzero offset',lambda r:r.update(offset=1)),
            ('wrong definition flags',lambda r:r.update(definition_flags=7)),('skipped initialization',lambda r:r.update(initialize=0)),
            ('wrong lookup',lambda r:r['lookup_class'].update(represented_type_id=4591)),('wrong loader',lambda r:r['lookup_class'].update(loader_index=1)),
            ('wrong module',lambda r:r['lookup_class'].update(module_index=66)),('missing ClassData',lambda r:r['class_data'].update(oop=0)),
            ('wrong ClassData type',lambda r:r['class_data'].update(type_id=4591)),('foreign protection domain',lambda r:r['protection_domain'].update(oop=16))]
        for index,(label,mutate)in enumerate(mutations):
            bad=copy.deepcopy(request);mutate(bad);path=out/f'invalid-{index}.json';path.write_text(json.dumps(bad),encoding='utf8');badref=A.artifact(path)
            reject(label,lambda badref=badref:F.qualify(sources,source['actual_parent'],badref))
        class OriginalProxy:
            def __init__(self,mutate):self.mutate=mutate
            def __getattr__(self,key):return getattr(sources,key)
            def raw(self,cls):
                value=sources.raw(cls)
                if cls['id']==proof['original_field_holder']['id']:value=copy.deepcopy(value);self.mutate(value)
                return value
        for field in proof['field_bindings']:
            slot=field['declared_slot']
            for label,mutate in [('mutable field',lambda r,slot=slot:r.fields[slot].update(access=r.fields[slot]['access']&~16)),('private field',lambda r,slot=slot:r.fields[slot].update(access=r.fields[slot]['access']|2))]:
                reject(label+' '+str(slot),lambda mutate=mutate:F.qualify(OriginalProxy(mutate),source['actual_parent'],capture_ref))
        reject('mutable original holder',lambda:F.qualify(OriginalProxy(lambda r:setattr(r,'access',r.access&~16)),source['actual_parent'],capture_ref))
        replay=F.reserve(sources,source['actual_parent'],ns['old_namespace'],capture_ref,source['definition_source'],source['metadata_view'],capacity=8);assert replay==ns
    hidden,ordinary=F.mixed_occupancy(ns);assert ns['all_slots'][-8:]==ns['slots']and not ns['named_additions']and len(ns['all_named_additions'])==3
    reject('named Class lost',lambda:F.mixed_occupancy(dict(ns,all_named_additions=ns['all_named_additions'][:-1])))
    reject('named Class counted as hidden',lambda:F.mixed_occupancy(dict(ns,all_slots=hidden+[ns['all_named_additions'][0]])))
    inputs += [ns['old_namespace'],source['metadata_view'],ns['base_prefix'],*proof['inputs']]
    for pin in inputs:A.checked(pin)
    receipt=out/'verification.json';receipt.write_text(json.dumps(dict(verified=True,source=ref,generic_original_dataflow_replayed=True,regressions=regressions,legal_parameter_rewrite_discovered_not_template_rejected=True,complete_mixed_namespace_replay_equal=True,rejected=rejected,inputs=inputs,inputs_before_after_equal=True,Native_or_JVM_executed=False,full_game_ready=False),indent=2)+'\n',encoding='utf8')
    print(json.dumps(dict(verified=True,rejections=len(rejected),regressions=len(regressions),receipt=A.artifact(receipt))),flush=True)

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source',type=Path,required=True);parser.add_argument('--regression-source',type=Path,nargs='*',default=[]);parser.add_argument('--output',type=Path,required=True)
    run(parser.parse_args())
