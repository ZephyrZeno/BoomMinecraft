"""Actual client clinit Class-to-ASM checks, not a native payload fixture."""
import argparse
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import sys

sys.dont_write_bytecode=True
ROOT=Path(__file__).resolve().parents[1]
sp=importlib.util.spec_from_file_location('render_lambda_Source_tests',ROOT/'scripts/vulkan_render_system_lambda_source.py')
S=importlib.util.module_from_spec(sp);sys.modules[sp.name]=S;sp.loader.exec_module(S)


def run(source_file,receipt):
    ref=S.artifact(source_file);proof,manifest,metadata,text,ASMs,bindings=S.validate(ref)
    generated=manifest['generated'];need=S.need
    envelope=S.source_envelope(text,manifest)
    need(envelope['public_count']==35 and envelope['procedure_count']==24 and envelope['FRAME_count']==12,'Whole TU has exactly one copy of every binding/PROC/PUBLIC/data label')
    need([g['type_id'] for g in generated]==[123645,123646,123647] and
         [m['id'] for g in generated for m in g['methods']]==list(range(601772,601781)),'Sparse ordinary identities append after real client capacities')
    need(manifest['appended_ranges']['fields']==[236692,236692] and all(g['layout']['fields']==[] for g in generated),'Zero capture fields do not allocate Java field IDs')
    real_methods=[]
    for g,asm in zip(generated,ASMs):
        plan=g['contract'];blob=S.checked(g['class_file']).read_bytes();raw=S.SOURCE.I.Source(blob)
        need(blob==S.SOURCE.generated_class(plan) and raw.name==plan['generated_name'] and raw.parent=='java/lang/Object'
             and raw.interfaces==[plan['interface']['name']] and raw.fields==[],'Entire genuine automatic Class structure')
        self_cp=[i for i,value in enumerate(raw.cp) if value and value[0]==7 and raw.text(value[1])==raw.name]
        need(len(self_cp)==1,'One nominal self Class CP entry for hidden-class internal references')
        for method,decl in zip(g['methods'],raw.methods):
            code=raw.code(decl)['bytes'];need(method['code_sha256']==hashlib.sha256(code).hexdigest(),'Actual complete method Code hash')
            real_methods.append(dict(UID=method['id'],name=method['name'],Code_hex=code.hex(),Code_SHA256=method['code_sha256']))
        method,code,ops,pc=S.ASM.actual_sam(g)
        need([o['opcode'] for o in ops[:2]]==[25,21] and pc==4 and ops[-1]['opcode']==177,'Actual ALOAD1/ILOAD2/call/RETURN')
        expected_return=9 if plan['implementation']['reference_kind']==9 else 7
        need(ASMs[generated.index(g)]['actual_method_PCs']['methods'][plan['sam_name']]['return_PC']==expected_return,'Five-byte invokeinterface and three-byte invokestatic have distinct real return PCs')
        need(asm['maintained_pending_template']['full_QWORD_pending'] and asm['maintained_pending_template']['complete_template_inverse']
             and asm['actual_method_PCs']['whole_PC_inverse'],'Whole inherited pending/cleanup and real-PC inverses')
        mid=method['id'];start=text.index('boom_m'+str(mid)+'_body PROC FRAME');end=text.index('boom_m'+str(mid)+'_body ENDP',start);sam=text[start:end]
        need('mov eax,DWORD PTR [r12+16]' in sam and 'mov QWORD PTR [rsp+320],rax' not in sam,'Exact int low32 and discarded void return register')
        need(plan['source_instruction']['method']==232460 and plan['source_instruction']['pc'] in (41,59,77),'Actual original clinit association, not a synthetic fixture')
    binding=bindings[generated[0]['contract']['binding_label']]
    need(binding['site']['opcode']==185 and binding['site']['resolved_method']==71115 and binding['site']['dispatch']['receiver_constraint']==7091
         and binding['actual_client_PE_linked'] is False and 'call boom_m71115\n' not in text,'Actual original public dispatch recipe, abstract declaration never called')
    need(all('call boom_m'+str(uid)+'\n' in text for uid in (232458,232459)),'Actual private implementation normal entries retained')
    need(metadata['failure_root_span']['cells']==3 and metadata['failure_root_span']['production_registered'] is False
         and metadata['actual_client_COFF_PE_or_runtime_admitted'] is False and metadata['metadata_ASM_generated'] is False,'Honest incomplete runtime metadata/root extension')
    rejected=[]
    # The previous complete TU is retained as a real regression input. This
    # inline mutation also works without any historical ignored directory.
    label=generated[0]['contract']['binding_label'];factory=next(m for m in generated[0]['methods'] if m['name']=='$capture')
    duplicate='\n.code\nPUBLIC '+label+'\n'+label+' PROC\n jmp boom_m'+str(factory['id'])+'\n'+label+' ENDP\n'
    for name,mutant in [('duplicate-factory-shim',text.replace('\nEND\n',duplicate+'\nEND\n')),
                        ('unbalanced-procedure-end',text.replace('boom_m601772 ENDP','boom_m601773 ENDP',1)),
                        ('duplicate-public-only',text.replace('PUBLIC '+label,'PUBLIC '+label+'\nPUBLIC '+label,1))]:
        try:S.source_envelope(mutant,manifest)
        except ValueError:rejected.append(name)
        else:raise AssertionError('Accepted whole-TU '+name)
    for name,change in (
        ('capture-added',lambda p:p.update(captures=['Ljava/lang/Object;'])),
        ('float-argument',lambda p:p.update(sam_arguments=[p['sam_arguments'][0],'F'])),
        ('long-argument',lambda p:p.update(sam_arguments=[p['sam_arguments'][0],'J'])),
        ('primitive-widening',lambda p:p.update(instantiated_arguments=[p['sam_arguments'][0],'B'])),
        ('primitive-result',lambda p:p.update(sam_result='I')),
        ('reference-result',lambda p:p.update(implementation_result='Ljava/lang/Object;')),
        ('unsupported-kind5',lambda p:p['implementation'].update(reference_kind=5))):
        plan=copy.deepcopy(generated[0]['contract']);change(plan)
        try:S.SOURCE.domain(plan)
        except ValueError:rejected.append(name)
        else:raise AssertionError('Accepted Source domain '+name)
    # These failures arise at the real REF9 renderer boundary and use actual
    # generated Class bytes. No Java payload or arbitrary callable is supplied.
    sources=S.SOURCE.C.Sources(Path(proof['batch']),Path(proof['plan']),S.checked(proof['lock']))
    for name,bad in [('missing-dispatch',None),('wrong-dispatch-method',copy.deepcopy(binding)),('wrong-interface-opcode',copy.deepcopy(binding))]:
        if name=='wrong-dispatch-method':bad['site']['resolved_method']+=1
        if name=='wrong-interface-opcode':bad['site']['opcode']=182
        try:S.ASM.body(generated[0],sources,bad)
        except ValueError:rejected.append(name)
        else:raise AssertionError('Accepted '+name)
    # Recomputed Class/Code hashes cannot bless an ALOAD of the int local.
    bad=copy.deepcopy(generated[0]);blob=bytearray(S.checked(bad['class_file']).read_bytes());method,code,_,_=S.ASM.actual_sam(bad)
    at=bytes(blob).find(code);need(at>=0 and code[:4]==bytes([25,1,21,2]),'Unique real SAM code mutation')
    blob[at+2]=25;out=Path(receipt).resolve().parent/'ri-void-int-as-reference.class'
    need(out.is_relative_to(ROOT/'.boom') and not out.exists(),'Fresh ignored negative generated Class')
    out.write_bytes(blob);bad['class_file']=S.artifact(out)
    raw=S.SOURCE.I.Source(bytes(blob));decl=next(m for m in raw.methods if m['name']==bad['contract']['sam_name'])
    next(m for m in bad['methods'] if m['name']==decl['name'])['code_sha256']=hashlib.sha256(raw.code(decl)['bytes']).hexdigest()
    try:S.ASM.body(bad,sources,binding)
    except ValueError:rejected.append('rehashed-Class-int-local-as-reference')
    else:raise AssertionError('Accepted rehashed wrong real Class')
    # The prior public machine-domain guard still rejects this shape.
    for g in generated[1:]:
        try:S.ASM.BOUNDARIES.BASE.primitive_body(g,sources)
        except ValueError:pass
        else:raise AssertionError('Old machine guard was widened')
    inputs=[ref,S.artifact(__file__),*proof['inputs'],*proof['outputs'].values(),S.artifact(out)]
    for g in generated:inputs.append(g['class_file'])
    for item in inputs:S.checked(item)
    return S.save(receipt,dict(schema='original_client_RenderSystem_three_Lambda_Source_tests_v1',verified=True,source_verification=ref,
        groups=['whole-original-client-clinit-CP41-59-77-Class-to-ASM-replay','three-real-ordinary-Classes-nine-real-Methods-and-single-self-CP',
            'actual-original-REF9-dispatch-and-two-private-static-normal-entries','exact-int-low32-void-and-actual-Context-Frame-PC-source',
            'sparse-metadata-plan-keeps-runtime-and-roots-unprovided','fourteen-real-domain-dispatch-envelope-and-rehashed-Class-rejections-old-machine-guard-retained'],
        group_count=6,rejected=rejected,rejected_count=len(rejected),whole_TU_Source_envelope=envelope,generated_method_Code=real_methods,
        old_machine_domain_widened=False,inputs=inputs,inputs_before_after_equal=True,
        ML_LINK_Native_JVM_GUI_GPU_Git_executed=False,actual_client_bootstrap_roots_or_getter_executed=False,full_game_ready=False))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--source-verification',type=Path,required=True);p.add_argument('--receipt',type=Path,required=True)
    a=p.parse_args();print(json.dumps(run(a.source_verification,a.receipt)),flush=True)
