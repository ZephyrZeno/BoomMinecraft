"""Pure original gfn/faz -> 667 CPU-input Source contract candidate.

No Java VM, native runtime, shader compiler, ASM, device, or draw is executed.
The bit-input reference is a development utility, not a Java-object reader.
"""
from pathlib import Path
import argparse
import copy
import hashlib
import importlib.util
import json
import struct
import sys
import zipfile

sys.dont_write_bytecode = True
ROOT = next(p for p in Path(__file__).resolve().parents if (p/'scripts/vulkan-ui-uniform-source.py').is_file())


def module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


U = module('draw676_uniform667', ROOT/'scripts/vulkan-ui-uniform-source.py')
S, I = U.S, U.S.IR
PROFILE = 'original-client-seven-UI-gfn-default-uniform-slice-v1'
RS = 'com/mojang/blaze3d/systems/RenderSystem'
MATRIX_COMPONENTS = tuple('m'+str(c)+str(r) for c in range(4) for r in range(4))
EXTRA_CLASS_SHA = {
    'fbl': 'd49fad3a671f193aaf9717fc1ba12246df308a4ad62f37566be626cfba8e05b2',
    'fav': 'd8129f9c0c797a448a9442beaf203539aa2d02b4b0518c7904d54acbad0b2e22',
}
JOML_CLASS_SHA = {
    'org/joml/Matrix4f': '1eaa5621369741c338ecd98795dc849c2d86c94bcd537b34fa32ebd5c7c01f19',
    'org/joml/MemUtil': '58f3470f4bdef7470d17587784625ec0c175b8b4d7f3fff30bb17de87b22996d',
    'org/joml/MemUtil$MemUtilNIO': '19fd5a252078986f36e80b47cbe35c784ad54a2322dedb9956184a8f6ed9ce99',
}
JOML_JAR_SHA = 'cac9f22f83a7aa33eebda73c16ff5261e3cb4911b6bafcf4c79ea486099d0c9a'
GETTERS = {'ColorModulator': 'getShaderColor', 'FogStart': 'getShaderFogStart',
    'FogEnd': 'getShaderFogEnd', 'FogColor': 'getShaderFogColor', 'FogShape': 'getShaderFogShape'}
PRIMARY_CONTRACTS = [
    dict(url='https://joml-ci.github.io/JOML/apidocs/org/joml/Matrix4f.html',
        scope='JOML1.10.5 get(FloatBuffer) column-major, current position, position unchanged; independently joined below to locked Code.'),
    dict(url='https://docs.vulkan.org/refpages/latest/refpages/source/VkViewport.html',
        scope='Negative viewport height replaces shader Y negation; matching y origin and actual device viewport limits required.'),
    dict(url='https://docs.vulkan.org/spec/latest/chapters/vertexpostproc.html',
        scope='Clipping precedes perspective division and viewport depth mapping. Default Vulkan z clip is zero to w.'),
    dict(url='https://docs.vulkan.org/refpages/latest/refpages/source/VkPipelineViewportDepthClipControlCreateInfoEXT.html',
        scope='negativeOneToOne requires enabled depthClipControl feature; it cannot be inferred from the1.2 device or existing lower.'),
]


def check(value, text):
    if not value:
        raise ValueError(text)


def digest(raw):
    return dict(size=len(raw), sha256=hashlib.sha256(raw).hexdigest())


def body(source, ordinal):
    return S._body(source, ordinal, I)


def method(source, ordinal):
    m, code, ops = body(source, ordinal)
    result = S._method_record(source, ordinal, I)
    result['operations'] = []
    for op in ops:
        row = dict(op)
        if isinstance(op['operand'], dict) and 'Constant' in op['operand'] and 178 <= op['opcode'] <= 186:
            row['source_symbol'] = source.symbol(op['operand']['Constant'])
        result['operations'].append(row)
    return result


def named_method(source, name, descriptor):
    found = [i for i,m in enumerate(source.methods) if (m['name'],m['descriptor']) == (name,descriptor)]
    check(len(found) == 1, 'Unique original declaration: '+source.name+'.'+name+descriptor)
    return found[0]


def nio_matrix_writes(source, ordinal, matrix):
    """Finite symbolic evaluation of the actual put0/putN primitive sequence.

    It understands only local loads, integer literals/add, scalar Matrix4f
    getters, FloatBuffer.put and return/pop; additional instructions reject.
    This is Source analysis, not execution of Java/native Unsafe code.
    """
    m, _, ops = body(source, ordinal)
    indexed = m['name'] == 'putN'
    check((m['name'], m['descriptor']) == (('putN','(Lorg/joml/Matrix4f;ILjava/nio/FloatBuffer;)V') if indexed else ('put0','(Lorg/joml/Matrix4f;Ljava/nio/FloatBuffer;)V')), 'Exact NIO mat4 overload')
    locals_ = {0: ('this',), 1: ('matrix',), 2: ('base',) if indexed else ('buffer',)}
    if indexed:
        locals_[3] = ('buffer',)
    stack, writes, getters = [], [], {}
    for op in ops:
        oc, operand = op['opcode'], op['operand']
        if oc in (42,43,44,45,26,27,28,29):
            stack.append(locals_[operand['Local']])
        elif 2 <= oc <= 8:
            stack.append(oc-3)
        elif oc in (16,17):
            stack.append(operand['Immediate'])
        elif oc == 96:
            right, left = stack.pop(), stack.pop()
            check(left == ('base',) and type(right) is int, 'Finite indexed NIO addition')
            stack.append(('base_plus', right))
        elif oc == 182:
            target = source.member(operand['Constant'])
            if target['owner'] == 'org/joml/Matrix4f' and target['descriptor'] == '()F':
                check(stack.pop() == ('matrix',), 'Getter reads original matrix parameter')
                name = target['name']
                check(name in MATRIX_COMPONENTS, 'Only exact16 scalar matrix getters')
                mi = named_method(matrix, name, '()F')
                _, _, getter_ops = body(matrix, mi)
                check([o['opcode'] for o in getter_ops] == [42,180,174] and matrix.member(getter_ops[1]['operand']['Constant']) == dict(owner='org/joml/Matrix4f', name=name, descriptor='F'), 'JOML component getter reads same named field')
                getters[name] = method(matrix, mi)
                stack.append(('component', name))
            else:
                check(target == dict(owner='java/nio/FloatBuffer', name='put', descriptor='(IF)Ljava/nio/FloatBuffer;', interface=False), 'Exact absolute FloatBuffer.put')
                value, index, buffer = stack.pop(), stack.pop(), stack.pop()
                check(buffer == ('buffer',) and value[0] == 'component', 'Original absolute NIO store shape')
                if indexed:
                    check(index == ('base',) or isinstance(index,tuple) and index[0]=='base_plus', 'Base-relative component index')
                    lane = 0 if index == ('base',) else index[1]
                else:
                    check(type(index) is int, 'Absolute zero-based NIO component index')
                    lane = index
                writes.append(dict(index=lane,component=value[1],PC=op['pc']))
                stack.append(('buffer',))
        elif oc == 87:
            check(stack.pop() == ('buffer',), 'Final returned NIO buffer discarded')
        elif oc == 177:
            check(not stack, 'NIO return has no pending operands')
        else:
            raise ValueError('Unadmitted NIO Source opcode '+str(oc))
    check([(x['index'],x['component']) for x in writes] == list(enumerate(MATRIX_COMPONENTS)), 'Derived column-major component sequence, no transpose')
    return dict(method=method(source,ordinal), writes=writes), getters


def project(resources, shader_classes, client_context, bridge_classes, joml_classes, uniform_contract,
            *, resource_epoch='original-pack', transform_chain=(), profile=PROFILE):
    """Pure, nonmutating projection from explicit original archive byte bundles."""
    check(profile == PROFILE, 'Exact finite gfn uniform-slice profile')
    check(set(bridge_classes) == set(EXTRA_CLASS_SHA) and set(joml_classes) == set(JOML_CLASS_SHA), 'Closed extra Class bundles')
    for bundle, identities in ((bridge_classes,EXTRA_CLASS_SHA),(joml_classes,JOML_CLASS_SHA)):
        for name, sha in identities.items():
            check(type(bundle[name]) is bytes and digest(bundle[name])['sha256'] == sha, 'Original extra Class identity: '+name)
    shader = S.project(resources, shader_classes, client_context, resource_epoch=resource_epoch, transform_chain=transform_chain)
    check(U.derive(shader) == uniform_contract, 'Exact667 contract replay from original664 Source, not caller-edited layouts')
    sources = {name: I.Source(raw) for name,raw in {**shader_classes,**bridge_classes,**joml_classes}.items()}
    gfn, faz, rs = sources['gfn'], sources['faz'], sources[RS]
    gfn_record = method(gfn,18)
    check(gfn_record['descriptor'] == '(Lfbn$c;Lorg/joml/Matrix4f;Lorg/joml/Matrix4f;Lfam;)V', 'Original gfn instance arguments, no synthetic receiver')
    _,_,drawops = body(gfn,18)
    suppliers = shader['Java_source']['uniform_suppliers']
    required_guards = {}
    for name,row in suppliers.items():
        candidates = [drawops[j:j+2] for j,o in enumerate(drawops[:-1]) if o['pc']<row['field_read_PC'] and o['opcode']==180 and gfn.member(o['operand']['Constant'])==row['field'] and drawops[j+1]['opcode']==198]
        check(len(candidates)==1, 'Single original nullable field guard: '+name)
        guard=candidates[0]
        check(guard[1]['operand']['Branch'] > row['setter_PC'], 'Original nullable uniform guard: '+name)
        required_guards[name] = dict(read_PC=guard[0]['pc'],ifnull_PC=guard[1]['pc'],skip_to_PC=guard[1]['operand']['Branch'],required_for_selected_program=True)
    # Matrix setter resets position, then get; upload's boolean is literal false.
    _,_,setter = body(faz,33)
    check(next(o for o in setter if o['pc']==4)['opcode'] == 3 and faz.member(next(o for o in setter if o['pc']==14)['operand']['Constant']) == dict(owner='org/joml/Matrix4f',name='get',descriptor='(Ljava/nio/FloatBuffer;)Ljava/nio/FloatBuffer;',interface=False), 'Position0 / exact original Matrix4f.get')
    _,_,upload = body(faz,38)
    check(next(o for o in upload if o['pc']==74)['opcode']==3 and faz.member(next(o for o in upload if o['pc']==79)['operand']['Constant']) == dict(owner=RS,name='glUniformMatrix4',descriptor='(IZLjava/nio/FloatBuffer;)V',interface=False), 'Original mat4 transpose=false path')
    matrix, nio = sources['org/joml/Matrix4f'], sources['org/joml/MemUtil$MemUtilNIO']
    put0, getters0 = nio_matrix_writes(nio,1,matrix)
    putn, gettersn = nio_matrix_writes(nio,2,matrix)
    check(getters0 == gettersn, 'Both absolute/indexed stores use identical scalar getters')
    mat_get = method(matrix,named_method(matrix,'get','(Ljava/nio/FloatBuffer;)Ljava/nio/FloatBuffer;'))
    check([(x['PC'],x['member']['name']) for x in mat_get['calls']] == [(5,'position'),(9,'put')], 'JOML publicget delegates at current FloatBuffer position')
    getter_sources = {}
    for name,getter in GETTERS.items():
        descriptor = suppliers[name]['value_calls'][0]['member']['descriptor']
        rec = method(rs,named_method(rs,getter,descriptor))
        check(rec['operations'][0]['source_symbol']['Method']['name']=='assertOnRenderThread' and rec['operations'][1]['opcode']==178, 'Original render-thread guarded getter')
        getter_sources[name] = dict(method=rec,field=rec['operations'][1]['source_symbol']['Field'])
    fog = sources['fav']
    fog_code = method(fog,3)
    check(fog_code['name']=='a' and fog_code['descriptor']=='()I' and fog_code['operations'][1]['source_symbol']['Field']==dict(owner='fav',name='c',descriptor='I'), 'FogShape genuine integer member')
    # Names/values are derived from the two original enum constructor calls.
    _,_,fog_init = body(fog,5)
    enum_rows = []
    for idx,op in enumerate(fog_init):
        if op['opcode']==183 and fog.member(op['operand']['Constant'])['owner']=='fav':
            a = fog_init[idx-3:idx]
            enum_rows.append(dict(name=S._str(a[0],fog),ordinal=S._int(a[1],fog),value=S._int(a[2],fog),constructor_PC=op['pc']))
    check(enum_rows == [dict(name='SPHERE',ordinal=0,value=0,constructor_PC=8),dict(name='CYLINDER',ordinal=1,value=1,constructor_PC=22)], 'Closed actual FogShape enum')
    fbl = sources['fbl']
    call_chain = [method(fbl,i) for i in (9,10,14)]
    calls = call_chain[1]['calls']
    check([(x['PC'],x['member']['owner'],x['member']['name']) for x in calls] == [(7,'fgo','Q'),(10,'fgo','aM'),(13,'gfn','a'),(17,'gfn','g'),(21,'fbl','c'),(25,'gfn','f')], 'Original defaultuniform/apply/draw/clear order')
    programs = []
    for program in uniform_contract['programs']:
        name = program['name']
        vertex_main = next(x for x in shader['programs'][name]['stages']['vertex']['functions'] if x['name']=='main')
        fragment_main = next(x for x in shader['programs'][name]['stages']['fragment']['functions'] if x['name']=='main')
        if name in ('position','rendertype_text'):
            fog_tokens=['fog_distance','(','Position',',','FogShape',')']
            check(any(vertex_main['tokens'][i:i+6]==fog_tokens for i in range(len(vertex_main['tokens'])-5)), 'Exact original fog input is untransformed Position')
        programs.append(dict(id=program['id'],name=name,preload=copy.deepcopy(shader['Java_source']['programs'][name]['preload']),
            required_uniforms=[x['name'] for x in program['uniform_block']['members']],
            required_getters=[GETTERS[x['name']] for x in program['uniform_block']['members'] if x['name'] in GETTERS],
            input_bytes=program['input_bytes'],snapshot_bytes=program['snapshot_bytes'],std140_bytes=program['std140_bytes'],present_mask=program['present_mask'],
            resources=copy.deepcopy(shader['programs'][name]['samplers']),
            original_vertex_main_token_SHA256=vertex_main['token_SHA256'],original_fragment_main_token_SHA256=fragment_main['token_SHA256'],
            fog_vertex_input='Position' if name in ('position','rendertype_text') else None,
            program_identity_from_vertex_format_alone=False,program_runtime_registry_admitted=False))
    model = dict(schema='original_gfn_uniform_adapter_Source_v1',profile=PROFILE,source_only=True,
        namespace=copy.deepcopy(client_context),shader_Source_cache_key=shader['cache_key'],resource_epoch=resource_epoch,
        uniform_contract_SHA256=uniform_contract['contract_SHA256'],uniform_layout_tag=uniform_contract['layout_tag'],
        source_Classes={n:dict(Class=digest(b),archive_entry=n+'.class',archive_SHA256=S.CLIENT_JAR_SHA256 if n in shader_classes or n in bridge_classes else JOML_JAR_SHA)
            for n,b in {**shader_classes,**bridge_classes,**joml_classes}.items()},
        original_entry=gfn_record,original_fbl_call_chain=call_chain,
        uniform_suppliers=copy.deepcopy(suppliers),required_uniform_null_guards=required_guards,
        getter_sources=getter_sources,FogShape=dict(getter=fog_code,constructor=method(fog,2),initializer=method(fog,5),constants=enum_rows),
        faz_setters=[method(faz,i) for i in (10,19,23,33)],faz_upload=method(faz,38),gfn_apply=method(gfn,4),
        matrix=dict(component_order=list(MATRIX_COMPONENTS),JOML_public_get=mat_get,NIO_put0=put0,NIO_putN=putn,scalar_getters=getters0,
            floatbuffer_position_at_faz_set=0,absolute_put_does_not_advance_position=True,upload_transpose=False,
            column_major=True,raw_Java_object_field_offsets_assumed=False,Unsafe_branch_executed_or_mapped=False,
            instruction='Read these16 logical float32 fields with real client FMAP/AOT readers; never borrow server offsets or invoke a JVM/Unsafe fallback.'),
        programs=programs,
        reference_input=dict(form='Explicit Source-labelled binary32 bit lanes; no live Java reads',matrix_locals=['local2','local3'],
            uniform_presence='Every required original gfn field must be present. Original nullable skip is not a complete667 input.',
            color='getShaderColor four lanes; no clamp',fog='FogStart/FogEnd/FogColor and fav.c signed int; fog only for position/text',
            JSON_defaults_used=False),
        snapshot_lifetime=dict(owner='Proposed original render journal/replay owner; not a runtime service implemented here',
            capture='On the genuine render thread at original gfn18 semantics; before later state mutation; no implicit early off-thread capture.',
            private_input='Capture all lanes before publishing; roots/array/object leases must cover any AOT helper/GC boundary.',
            destination='Fresh distinct0state snapshot, retained read lease, immutable afterReady;667 atomically publishes.',
            consumer='CPU record journal retains payload; any upload/descriptors/GPU buffer remain pinned until real submitted completion. No reset/recycle API.',
            frame='Snapshot identity is separate from canonical RecordGuard192/Frame128. Never cache a frame lease or submit at this stage.'),
        coordinate_boundary=dict(writer_mutates_coordinates=False,shader_source_expressions_mutated=False,
            matrix_transpose=False,implicit_projection_Y_or_Z_change=False,
            shader_position='Original ProjMat * ModelViewMat * vec4(Position,1). In these actual position/text programs fog_distance consumes Position directly, not ModelView-transformed Position.',
            Y='Pipeline must choose target logical row/origin and viewport signs exactly once. Negative height with y at lower edge can avoid a shader Y flip; no such policy admitted here.',
            Z='Default Vulkan clips z in[0,w], while original GL projection uses[-w,w]. Changing min/maxDepth alone does not change pre-viewport clipping.',
            choices=[dict(kind='EXT_depth_clip_control',required='Feature queried+enabled, pipeline negativeOneToOne true, matching viewport depth mapping; unchanged667 matrices.'),
                dict(kind='explicit_derived_projection_or_postshader',required='A new separately admitted pipeline profile may use z_new=(z_old+w_old)/2. Projection correction is left-multiplied C*P; do not change ModelViewMat/fog or apply twice.')],
            existing_Vulkan12_lower_or_647_enables_depthClipControl_proved=False,pipeline_admitted=False),
        proposed_ASM_boundary=dict(status='Design only; not production exports or allocated runtime IDs',
            call='capture(Context32*, JavaDrawArgs40*, UIUniformAdapterPool192*, UniformOutput32*)',
            JavaDrawArgs40=['this:gfn','mode:fbn$c','modelView:Matrix4f','projection:Matrix4f','window:fam'],
            arguments_are_raw_instance_order=True,first_context_error_preserved=True,incoming_kind_or_pending_short_circuits=True,
            output32=dict(snapshot_pointer=0,snapshot_bytes=8,expected_local_program=12,registry_generation=16,draw_sequence=24),
            pool192=dict(header='D0 magic/D4 ABI/D8 bytes/D12 source-capabilitymask',Q16='Source layout tag',Q24='real client runtime domain identity',
                Q32='genuine AOT render-thread check',Q40='program registry resolve',Q48='required uniform-presence validate',
                Q56='Matrix4f logical16lane capture',Q64='Source-labelled RenderSystem getter capture',Q72='fav.c capture',
                Q80='registered VM root-scope begin',Q88='root-scope end',Q96='exact667 snapshot_write',Q104='registry owner',
                Q112='VM root owner',Q120='reserved zero',Q128='reserved zero',Q136='reserved zero',Q144='reserved zero',Q152='reserved zero',Q160='reserved zero',Q168='reserved zero',Q176='reserved zero',Q184='reserved zero'),
            actual_AOT_callbacks_or_layouts_supplied=False,capability_mask_current=0,
            protocol='Validate source/domain/thread/program/generations/requiredfields; acquire real roots; copy private188B max; finally release roots preservingfirst32; only then invoke667 for a fresh output. No GL uploads or draw/present.'),
        required_runtime_work=[
            'Selected client namespace and physical Matrix4f/faz/gfn/RenderSystem/FogShape fields, arrays and exact AOT entries.',
            'Program registry binds shader object to original ges publication/name, Source key and reload/object generation; same format is insufficient.',
            'Render-thread/deferred replay timing and real Java root leases; callbacks with no genuine AOT source remain unsupported.',
            'Original seven-program pipeline/state/destination LOAD+alpha, coordinate and depth-clip admission;667 carries ColorModulator alpha unchanged and does not decide color write masks.',
            'Dynamic Sampler0/2 registry+texture leases and UI buffer/descriptor upload/completion lifetime.',
            'Current canonical record-only frame guard and later Window.flip submit/present boundary; automatic startup chain.'],
        primary_contracts=copy.deepcopy(PRIMARY_CONTRACTS),actual_IDs_allocated=False,ASM_generated=False,
        original_Java_adapter=False,Vulkan_draw_or_GPU_executed=False,full_game_ready=False)
    model['cache_key'] = S.canonical(model)
    return model


def finite_bits(value):
    check(type(value) is int and 0 <= value <= 0xffffffff and value & 0x7f800000 != 0x7f800000, 'Finite explicit binary32 bit lane required')
    return value


def capture_reference(model, selector, draw, getter_bits):
    """Build667 input bytes from controlled, already captured semantic values.

    This never reads Java memory, asserts real thread ownership, publishes a
    Ready snapshot, validates a device/frame, or admits a pipeline.
    """
    check(model['profile']==PROFILE and model['source_only'] and not model['original_Java_adapter'], 'Source-only model required')
    check(set(selector)=={'program','publication_field','resource_epoch','registry_generation','shader_generation'}, 'Complete source-labelled program selection')
    programs=[p for p in model['programs'] if p['name']==selector['program']]
    check(len(programs)==1, 'One of the seven original programs required')
    p=programs[0]
    check(selector['publication_field']==p['preload']['publication_field'] and selector['resource_epoch']==model['resource_epoch'], 'Program publication and reload identity')
    check(all(type(selector[k]) is int and 0 < selector[k] < 1<<64 for k in ('registry_generation','shader_generation')), 'Explicit live generation placeholders, not program inference')
    check(set(draw)=={'entry','render_thread_checked','uniforms_present','local2','local3'} and draw['entry']=={k:model['original_entry'][k] for k in ('owner','declared_slot','descriptor','Code')} and draw['render_thread_checked'] is True, 'Exact Source entry and explicitly controlled render-thread assertion')
    check(type(draw['uniforms_present']) is list and len(draw['uniforms_present'])==len(set(draw['uniforms_present'])) and set(draw['uniforms_present'])==set(p['required_uniforms']), 'Every required uniform present; no defaults or duplicate fields')
    check(set(getter_bits)==set(p['required_getters']), 'Complete selected getter set, no guessed/stale/extra values')
    output=bytearray(p['input_bytes']);struct.pack_into('<4I',output,0,U.MAGIC,1,p['id'],p['present_mask'])
    for local,offset in (('local2',16),('local3',80)):
        matrix=draw[local];check(type(matrix)is dict and set(matrix)==set(MATRIX_COMPONENTS), 'Complete named16component matrix, not an ambiguous row-major list')
        for i,name in enumerate(model['matrix']['component_order']):struct.pack_into('<I',output,offset+4*i,finite_bits(matrix[name]))
    for name,offset,count in (('getShaderColor',144,4),('getShaderFogStart',160,1),('getShaderFogEnd',164,1),('getShaderFogColor',168,4)):
        if name not in getter_bits:continue
        raw=getter_bits[name];check(type(raw)is list and len(raw)==count, 'Exact getter component count')
        for i,value in enumerate(raw):struct.pack_into('<I',output,offset+4*i,finite_bits(value))
    if 'getShaderFogShape' in getter_bits:
        shape=getter_bits['getShaderFogShape'];check(type(shape)is dict and set(shape)=={'enum_name','value'}, 'Actual Source FogShape enum value required')
        check(any(shape==dict(enum_name=x['name'],value=x['value']) for x in model['FogShape']['constants']), 'Original FogShape name/value pair')
        struct.pack_into('<i',output,184,shape['value'])
    return bytes(output)


def load_original_inputs(shader_verification, uniform_verification, client_lock):
    proof, shader, shader_inputs = U.B.source_inputs(shader_verification)
    prepared, contract = U.load_prepared(uniform_verification)
    check(prepared['shader_source_verification']==S.artifact(shader_verification), '667 directly binds this664 Source')
    check(U.derive(shader)==contract, 'Explicit snapshot contract exact')
    lock=S.unique_json(Path(client_lock).read_bytes())
    check(lock['side']=='client' and lock['game_version']=='1.21.1' and lock['fingerprint']==S.CLIENT_INPUT, 'Original1.21.1 client lock')
    client=next(x for x in lock['files'] if x['digest']['sha256']==S.CLIENT_JAR_SHA256)
    joml=next(x for x in lock['files'] if x['id']=='libraries/org/joml/joml/1.10.5/joml-1.10.5.jar')
    S.checked(client);S.checked(joml);check(joml['digest']['sha256']==JOML_JAR_SHA, 'Locked JOML1.10.5 jar')
    resources,classes,context,client_inputs=S.load_inputs(proof['inputs'][0]['path'],proof['inputs'][1]['path'])
    with zipfile.ZipFile(client['path']) as archive:extra={n:archive.read(n+'.class') for n in EXTRA_CLASS_SHA}
    with zipfile.ZipFile(joml['path']) as archive:jclasses={n:archive.read(n+'.class') for n in JOML_CLASS_SHA}
    inputs=[S.artifact(p) for p in (shader_verification,uniform_verification,client_lock,__file__,U.__file__,S.__file__,U.B.__file__,I.__file__)]+[proof['source_model'],prepared['contract'],client,joml]
    inputs += shader_inputs + client_inputs + proof['inputs'] + prepared['inputs']
    unique = {}
    for value in inputs:
        canonical = dict(path=value['path'], digest={key:value['digest'][key] for key in ('size','sha256')})
        key = canonical['path'].casefold()
        check(key not in unique or unique[key] == canonical, 'Conflicting direct input identity')
        unique[key] = canonical
    return (resources,classes,context,extra,jclasses,contract),shader,list(unique.values())


def prepare(args):
    values,shader,inputs=load_original_inputs(args.shader_source_verification,args.uniform_verification,args.client_lock)
    model=project(*values,resource_epoch=shader['resource_pack_epoch'],transform_chain=shader['transform_chain'])
    out=Path(args.output).resolve();check(not out.exists() and any(out.is_relative_to(ROOT/n) for n in ('.boom','target','dist')), 'Fresh ignored output only')
    out.mkdir(parents=True)
    m=S.save(out/'model.json',model)
    for ref in inputs:S.checked(ref)
    proof=S.save(out/'verification.json',dict(verified=True,Source_only=True,model=m,inputs=inputs,inputs_before_after_equal=True,
        no_actual_IDs=True,no_ASM_ML_LINK_Native_GPU_Guest=True,original_Java_adapter=False,full_game_ready=False))
    print(json.dumps(dict(verified=True,model=m,verification=proof)))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('shader-source-verification','uniform-verification','client-lock','output'):p.add_argument('--'+name,type=Path,required=True)
    prepare(p.parse_args())
