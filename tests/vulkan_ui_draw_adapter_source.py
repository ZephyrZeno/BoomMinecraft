"""Finite pure-Source checks for the proposed gfn uniform capture slice.

No assembler, compiler, native snapshot writer, Java VM or GPU is invoked.
"""
from pathlib import Path
import argparse
import copy
import importlib.util
import json
import struct
import sys

sys.dont_write_bytecode=True
ROOT=next(p for p in Path(__file__).resolve().parents if (p/'scripts/vulkan-ui-uniform-source.py').is_file())
API=Path(__file__).resolve().parents[1]/'scripts/vulkan-ui-draw-adapter-source.py'
s=importlib.util.spec_from_file_location('source676_candidate',API);A=importlib.util.module_from_spec(s);s.loader.exec_module(A)


def require(value,message):
    if not value:raise AssertionError(message)


def rejected(fn):
    try:fn()
    except (ValueError,KeyError,TypeError,OverflowError,struct.error):return
    raise AssertionError('Malformed Source/reference input accepted')


def bits(value):return struct.unpack('<I',struct.pack('<f',value))[0]


def sample(model,pid):
    p=model['programs'][pid-1]
    selector=dict(program=p['name'],publication_field=copy.deepcopy(p['preload']['publication_field']),resource_epoch=model['resource_epoch'],registry_generation=19,shader_generation=37)
    draw=dict(entry={k:copy.deepcopy(model['original_entry'][k]) for k in ('owner','declared_slot','descriptor','Code')},render_thread_checked=True,
        uniforms_present=list(p['required_uniforms']),
        local2={name:bits(float(11*c+3*r)+0.25) for c in range(4) for r in range(4) for name in ['m'+str(c)+str(r)]},
        local3={name:bits(float(23*c-5*r)-0.5) for c in range(4) for r in range(4) for name in ['m'+str(c)+str(r)]})
    draw['local2']['m00']=0x80000000
    values={'getShaderColor':[bits(0.25),bits(-0.5),bits(0.75),bits(0.375)],
        'getShaderFogStart':[bits(-3.5)],'getShaderFogEnd':[bits(18.25)],
        'getShaderFogColor':[bits(0.125),bits(0.25),bits(0.5),0x80000000],
        'getShaderFogShape':dict(enum_name='CYLINDER',value=1)}
    return selector,draw,{k:values[k] for k in p['required_getters']}


def main(args):
    values,shader,inputs=A.load_original_inputs(args.shader_source_verification,args.uniform_verification,args.client_lock)
    before_bundle=copy.deepcopy(values)
    model=A.project(*values,resource_epoch=shader['resource_pack_epoch'],transform_chain=shader['transform_chain'])
    require(values==before_bundle,'Pure projection mutated caller data')
    proof=A.S.unique_json(Path(args.source_verification).read_bytes())
    for ref in proof['inputs']:A.S.checked(ref)
    require(proof['verified'] and proof['Source_only'] and A.S.unique_json(A.S.checked(proof['model']).read_bytes())==model,'CLI complete model replay')
    inputs += [A.S.artifact(p) for p in (API,__file__,args.source_verification)] + [proof['model']]
    groups=[];rejections=0;packets=[]
    def reject(fn):
        nonlocal rejections
        rejected(fn);rejections+=1
    groups.append('original664-and667-whole-contract-replay-plus-extra-Class-and-no-input-mutation')
    shader_proof,_,shader_direct=A.U.B.source_inputs(args.shader_source_verification)
    uniform_proof,_=A.U.load_prepared(args.uniform_verification)
    recorded={value['path'].casefold():(value['digest']['size'],value['digest']['sha256']) for value in inputs}
    for value in shader_direct+shader_proof['inputs']+uniform_proof['inputs']:
        require(recorded.get(value['path'].casefold())==(value['digest']['size'],value['digest']['sha256']),
            'Every live shader/uniform/client Source dependency retained for the final hash check')
    groups.append('complete-direct-input-retention-including-replayed-shader-and-uniform-dependencies')
    require(model['matrix']['component_order']==list(A.MATRIX_COMPONENTS),'Column-major16component sequence')
    for name in ('NIO_put0','NIO_putN'):
        require([(x['index'],x['component']) for x in model['matrix'][name]['writes']]==list(enumerate(A.MATRIX_COMPONENTS)),'Derived actual zero/base-relative NIO stores')
    require(model['matrix']['floatbuffer_position_at_faz_set']==0 and model['matrix']['absolute_put_does_not_advance_position'] and model['matrix']['upload_transpose'] is False,'Actual position and transpose contract')
    groups.append('actual-JOML-put0-putN-and16scalar-getters-preserve-original-order')
    for pid in range(1,8):
        selection,draw,getters=sample(model,pid);original=copy.deepcopy((selection,draw,getters))
        raw=A.capture_reference(model,selection,draw,getters);p=model['programs'][pid-1]
        require(len(raw)==p['input_bytes'] and struct.unpack_from('<4I',raw)==(A.U.MAGIC,1,pid,p['present_mask']),'Exact667 input')
        floats=lambda vals:[struct.unpack('<f',struct.pack('<I',x))[0] for x in vals]
        reference={'ModelViewMat':floats([draw['local2'][k] for k in A.MATRIX_COMPONENTS]),'ProjMat':floats([draw['local3'][k] for k in A.MATRIX_COMPONENTS]),'ColorModulator':floats(getters['getShaderColor'])}
        for field,getter in A.GETTERS.items():
            if field in ('ColorModulator','FogShape') or getter not in getters:continue
            reference[field]=floats(getters[getter])
        if 'getShaderFogShape' in getters:reference['FogShape']=[getters['getShaderFogShape']['value']]
        expected_input,expected_payload=A.U.explicit_input(values[5],pid,reference)
        require(raw==expected_input and A.U.copy_plan_reference(values[5],pid,raw)==expected_payload,'All seven complete payloads match independent formal664 packer')
        require((selection,draw,getters)==original,'Input reference builder mutated caller data')
        require(raw[16:20]==bytes.fromhex('00000080') and struct.unpack_from('<I',raw,156)[0]==bits(0.375),'Signedzero and original color alpha unchanged')
        packets.append(dict(program=p['name'],input_digest=A.digest(raw),payload_digest=A.digest(expected_payload),input_bytes=len(raw),snapshot_not_published=True))
    groups.append('all7-controlled-inputs-equal667-header-and-independent664-full-std140-reference')
    sel,draw,getters=sample(model,1)
    for name in ('local2','local3'):
        bad=copy.deepcopy(draw);del bad[name]['m12'];reject(lambda b=bad:A.capture_reference(model,sel,b,getters))
        bad=copy.deepcopy(draw);bad[name]=list(bad[name].values());reject(lambda b=bad:A.capture_reference(model,sel,b,getters))
        bad=copy.deepcopy(draw);bad[name]['m12']=True;reject(lambda b=bad:A.capture_reference(model,sel,b,getters))
    groups.append('missing-ambiguous-row-major-or-bool-matrix-lanes-reject')
    for pid in range(1,8):
        sel,draw,getters=sample(model,pid)
        bad=copy.deepcopy(draw);bad['uniforms_present'].pop();reject(lambda b=bad,s=sel,g=getters:A.capture_reference(model,s,b,g))
        bad=copy.deepcopy(draw);bad['uniforms_present'].append(bad['uniforms_present'][0]);reject(lambda b=bad,s=sel,g=getters:A.capture_reference(model,s,b,g))
        bad=copy.deepcopy(getters);del bad['getShaderColor'];reject(lambda b=bad,s=sel,d=draw:A.capture_reference(model,s,d,b))
        bad=copy.deepcopy(getters);bad['getShaderColor']=[bits(1.)]*3;reject(lambda b=bad,s=sel,d=draw:A.capture_reference(model,s,d,b))
    groups.append('all7-required-uniforms-and-exact-getter-components-no-defaults')
    sel,draw,getters=sample(model,1)
    bad=copy.deepcopy(getters);bad['getShaderFogEnd']=[bits(1.)];reject(lambda:A.capture_reference(model,sel,draw,bad))
    for value in (0x7fc12345,0x7f800000,0xff800000,-1,1<<32,False):
        bad=copy.deepcopy(draw);bad['local3']['m31']=value;reject(lambda b=bad:A.capture_reference(model,sel,b,getters))
    for value in (0x7fc12345,0x7f800000,0xff800000):
        bad=copy.deepcopy(getters);bad['getShaderColor'][2]=value;reject(lambda b=bad:A.capture_reference(model,sel,draw,b))
    groups.append('nonfinite-or-non-binary32-lanes-and-extra-fog-on-basic-reject')
    sel,draw,getters=sample(model,7)
    for shape in (1,dict(enum_name='SPHERE',value=1),dict(enum_name='CYLINDER',value=0),dict(enum_name='NEW',value=0),dict(enum_name='CYLINDER',value=0x3f800000)):
        bad=copy.deepcopy(getters);bad['getShaderFogShape']=shape;reject(lambda b=bad:A.capture_reference(model,sel,draw,b))
    groups.append('genuine-original-FogShape-name-integer-pair-required')
    sel,draw,getters=sample(model,1)
    for name,value in [('program','blit_screen'),('program','rendertype_gui_overlay'),('publication_field',model['programs'][1]['preload']['publication_field']),('resource_epoch','stale-pack'),('registry_generation',0),('shader_generation',False)]:
        bad=copy.deepcopy(sel);bad[name]=value;reject(lambda b=bad:A.capture_reference(model,b,draw,getters))
    groups.append('same-format-gui-overlay-resource-publication-and-generation-mismatch-reject')
    for name,value in [('owner','server-original-class'),('declared_slot',17),('descriptor','()V'),('Code',dict(size=270,sha256='0'*64))]:
        bad=copy.deepcopy(draw);bad['entry'][name]=value;reject(lambda b=bad:A.capture_reference(model,sel,b,getters))
    bad=copy.deepcopy(draw);bad['render_thread_checked']=False;reject(lambda:A.capture_reference(model,sel,bad,getters))
    bad=copy.deepcopy(draw);bad['transpose']=True;reject(lambda:A.capture_reference(model,sel,bad,getters))
    groups.append('wrong-source-entry-Code-declaration-or-thread-and-implicit-transpose-reject')
    for name in ('gfn','faz'):
        v=copy.deepcopy(values);raw=bytearray(v[1][name]);raw[-1]^=1;v[1][name]=bytes(raw)
        reject(lambda v=v:A.project(*v))
    for name in ('fbl','fav'):
        v=copy.deepcopy(values);v[3][name]=v[3][name][:-1];reject(lambda v=v:A.project(*v))
    for name in A.JOML_CLASS_SHA:
        v=copy.deepcopy(values);v[4][name]=v[4][name][:-1];reject(lambda v=v:A.project(*v))
    groups.append('original-gfn-faz-bridge-and-JOML-Class-byte-mutations-reject')
    v=copy.deepcopy(values);v[2]['Object_array']['id']=58257;reject(lambda:A.project(*v))
    v=copy.deepcopy(values);v[2]['type_capacity']=112000;reject(lambda:A.project(*v))
    reject(lambda:A.project(*values,profile='generic-GL-upload-or-server'))
    for name in ('setter_PC','field_read_PC'):
        v=copy.deepcopy(values);v[5]['original_Java_uniform_suppliers']['ModelViewMat'][name]+=1;reject(lambda v=v:A.project(*v))
    groups.append('client-namespace-and667-provenance-CP-PC-profile-mutations-reject')
    # Real fbl off-thread lambda copies matrices when the lambda runs, not at
    # queue insertion. This is an original bytecode fact, not an executed queue.
    replay=model['original_fbl_call_chain'][2]
    require([(x['PC'],x['member']['descriptor']) for x in replay['calls'] if x['member']['name']=='<init>']==[(6,'(Lorg/joml/Matrix4fc;)V'),(14,'(Lorg/joml/Matrix4fc;)V')],'Actual copies are in replay body')
    require('no implicit early' in model['snapshot_lifetime']['capture'].lower(),'No moving captures across original replay boundary')
    require(not model['coordinate_boundary']['writer_mutates_coordinates'] and not model['coordinate_boundary']['pipeline_admitted'],'No Source-only coordinate admission')
    # Algebraic specification only: C left-multiplied after P maps GL endpoints
    # without changing the ModelView/fog transform. No implementation does this.
    remap=lambda z,w:(z+w)/2
    require(remap(-3.,3.)==0. and remap(3.,3.)==3.,'Explicit hypothetical Z endpoints')
    require((80+(-80)/2)+(-80)/2*1==0 and (80+(-80)/2)+(-80)/2*(-1)==80,'Hypothetical negative viewport endpoints')
    groups.append('original-replay-copy-boundary-and-explicit-coordinate-equations-without-runtime-admission')
    alt_shader=A.S.project(values[0],values[1],values[2],resource_epoch='reload-source-test')
    v=list(copy.deepcopy(values));v[5]=A.U.derive(alt_shader)
    alternate=A.project(*v,resource_epoch='reload-source-test')
    require(alternate['cache_key']!=model['cache_key'] and alternate['uniform_layout_tag']!=model['uniform_layout_tag'],'Reload invalidates both Source capture and667 tag')
    reject(lambda:A.capture_reference(alternate,*sample(model,1)))
    groups.append('real-Source-reload-changes-layout-tag-and-old-selector-rejects')
    for ref in inputs:A.S.checked(ref)
    result=dict(verified=True,Source_only=True,groups=len(groups),cases=groups,rejected_cases=rejections,
        seven_controlled_inputs=packets,inputs=inputs,inputs_before_after_equal=True,
        Source_model=A.S.artifact(A.S.checked(proof['model'])),source_contract_reference_only=True,
        Java_object_readers_or_root_scope_executed=False,ASM_ML_LINK_Native_GPU_Guest_Git=False,
        AOT_callback_mask=0,pipeline_or_coordinate_admitted=False,snapshot_Ready_publication_executed=False,
        actual_IDs_allocated=False,original_Java_adapter=False,full_game_ready=False)
    ref=A.S.save(args.receipt,result);print(json.dumps(dict(verified=True,groups=len(groups),rejected_cases=rejections,receipt=ref)))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('shader-source-verification','uniform-verification','client-lock','source-verification','receipt'):p.add_argument('--'+name,type=Path,required=True)
    main(p.parse_args())
