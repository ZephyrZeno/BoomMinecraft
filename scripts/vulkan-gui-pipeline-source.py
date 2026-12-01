"""Pure original1.21.1 rendertype_gui pipeline-state Source projection.

No GL call, Java execution, native state write, assembly or Vulkan operation.
Logical-state resolution is a build/reference utility, never runtime admission.
"""
from pathlib import Path
import argparse
import copy
import hashlib
import importlib.util
import json
import math
import sys
import zipfile

sys.dont_write_bytecode = True
ROOT = next(p for p in Path(__file__).resolve().parents if (p/'Cargo.toml').is_file())
spec = importlib.util.spec_from_file_location('gui_pipeline_original_UI_reader', ROOT/'scripts/vulkan-ui-shader-source.py')
S = importlib.util.module_from_spec(spec)
spec.loader.exec_module(S)
I = S.IR
PROFILE = 'minecraft-1.21.1-original-rendertype-gui-pipeline-source-v1'
RS = 'com/mojang/blaze3d/systems/RenderSystem'
CLIENT_JAR_SHA256 = S.CLIENT_JAR_SHA256
SHADER_MODEL_CANONICAL = '7462f5f1298eaef7afd107343959708c491c2c5bcb2eb6464ea7b5f9d25c25d9'
UNIFORM_MODEL_CANONICAL = '2703b5a1712e42887ba0af4bd32e2495c8b26bd3670fa12dee601e332f9613f4'
CLASS_IDENTITIES = {'gfg': {'size': 14347, 'sha256': '016d8817b3baa226ab4ccbdbc66c5fce8a594a41fe63d7a659032976a79a56d4'}, 'gfg$c': {'size': 1186, 'sha256': 'c2b97aeb5e65ee95dc3feb9cae83866b885652c11f29a88567cc34e1c317c83a'}, 'gfg$d': {'size': 1757, 'sha256': 'dfd3a2f43bd4f678ef1f6ea727c20416a234d216216b9a2872db09e87b9f69fb'}, 'gfg$q': {'size': 1823, 'sha256': 'f4dc00e1ecb21f4e27c4d96a819810b0a093729767e09d6470676fcd2a832433'}, 'gfg$m': {'size': 2521, 'sha256': '2b0afce39fae007c9c5c51a56b6013762f056cd1ba3fb802f7833f75c9981bc0'}, 'gfg$b': {'size': 425, 'sha256': '53faa250a0f4f38a3fb6a02fd620f977edc41966727fdf34faeefe368eb5bbd9'}, 'gfh': {'size': 22007, 'sha256': '366214ab2dd5fc0e7d16117afd55cfc14e4e733b5c94c4722d8a8a8b720cb7d2'}, 'gfh$a': {'size': 4397, 'sha256': '74bbcfb13a56c87545c5161912dad1ed7d1c8cd2a806471069dfaf47ac6e3c04'}, 'gfh$b': {'size': 2794, 'sha256': '30e3da1bc1264f22b630e66ac4959bdd54dd99c1876ded60a23f4f6da9f5d822'}, 'gfh$b$a': {'size': 3067, 'sha256': '01337c079a31db2cb9f142e6e65172f3cceb65c7822351494f424b92266b5a3d'}, 'fhz': {'size': 25717, 'sha256': '49172a45fa0616a78eef70765361dfb4dece99add5cd2b019986a1c5e13a634e'}, 'fbl': {'size': 5156, 'sha256': 'd49fad3a671f193aaf9717fc1ba12246df308a4ad62f37566be626cfba8e05b2'}, 'fbe': {'size': 2191, 'sha256': 'e97a88bd6ef5b4faee360cd2366f2e16a32e07241bf66fe967bea6476c356824'}, 'fbn$c': {'size': 1924, 'sha256': 'ce463a1b9692faeae8723fe81d8f7f4a0489cd2bb28ca347ab560eebaa47b347'}, 'ges': {'size': 42340, 'sha256': '6d06ac777222679cec672db3eccbcbe8815bcd357f98920c6892e16a850d0076'}, 'gfn': {'size': 13865, 'sha256': '78fea0067c9dc2c431ab51b8da2b4bda3b16c95f414274ec0c3b27ea30a81e77'}, 'com/mojang/blaze3d/systems/RenderSystem': {'size': 26319, 'sha256': '9cc9c832a9d4b5aa71515a31583853f6b9e9ffc0f4258bd1d7568bb7178325dc'}, 'com/mojang/blaze3d/platform/GlStateManager': {'size': 23629, 'sha256': 'ab3f4c18964cdc91a179a7160534bae0e8977c96779d987b71723e7cc8a0ae73'}}


def check(value, message):
    if not value:
        raise ValueError(message)


def digest(blob):
    return dict(size=len(blob), sha256=hashlib.sha256(blob).hexdigest())


def canonical(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode()).hexdigest()


def body(raw, slot):
    method = raw.methods[slot]
    code = raw.code(method)
    check(code is not None, 'Original Code required')
    return method, code['bytes'], list(I.stream(code['bytes']))


def named(raw, name, descriptor):
    matches = [i for i, m in enumerate(raw.methods) if (m['name'], m['descriptor']) == (name, descriptor)]
    check(len(matches) == 1, 'Unique original method required: '+raw.name+'.'+name+descriptor)
    return matches[0]


def symbol(raw, op):
    operand = op['operand']
    if not isinstance(operand, dict):
        return None
    if op['opcode'] == 185:
        return raw.symbol(operand['Interface']['constant'])
    return raw.symbol(operand['Constant']) if 'Constant' in operand else None


def proof(raw, slot, selected=None):
    method, code, ops = body(raw, slot)
    if selected is not None:
        ops = selected
    rows = []
    for op in ops:
        row = dict(PC=op['pc'], opcode=op['opcode'])
        sym = symbol(raw, op)
        if sym is not None:
            row['symbol'] = sym
            if 'InvokeDynamic' in sym:
                args = sym['InvokeDynamic']['arguments']
                if len(args) > 1:
                    row['implementation_handle'] = raw.symbol(args[1])
        elif isinstance(op['operand'], dict):
            row['operand'] = op['operand']
        rows.append(row)
    return dict(owner=raw.name, Class=CLASS_IDENTITIES[raw.name], declared_slot=slot,
                name=method['name'], descriptor=method['descriptor'], access=method['access'],
                Code=digest(code), instructions=rows)


def field_initialization(raw, field):
    slot = named(raw, '<clinit>', '()V')
    _, _, ops = body(raw, slot)
    ends = [i for i, op in enumerate(ops) if op['opcode'] == 179 and raw.member(op['operand']['Constant'])['name'] == field]
    check(len(ends) == 1, 'One original field initialization required')
    end = ends[0]
    previous = max((i for i in range(end) if ops[i]['opcode'] == 179), default=-1)
    return proof(raw, slot, ops[previous+1:end+1]), ops[previous+1:end+1]


def callback(raw, field_proof, ordinal=0, expected_kind=6):
    rows = [r for r in field_proof['instructions'] if 'implementation_handle' in r]
    check(0 <= ordinal < len(rows), 'Source lambda ordinal')
    handle = rows[ordinal]['implementation_handle']['Handle']
    check(handle['reference_kind'] == expected_kind and handle['interface'] is False, 'Exact Source callback reference kind')
    return handle, rows[ordinal]['PC']


def arguments(descriptor):
    # Exact parameter arity only; arrays and references occupy one operand.
    check(descriptor.startswith('('), 'Method descriptor required')
    i, result = 1, []
    while descriptor[i] != ')':
        start = i
        while descriptor[i] == '[':
            i += 1
        if descriptor[i] == 'L':
            i = descriptor.index(';', i)+1
        else:
            check(descriptor[i] in 'ZBCSIJFD', 'Finite JVM descriptor')
            i += 1
        result.append(descriptor[start:i])
    return result


def static_effects(raw, slot, bindings):
    """Evaluate only finite constant/branch Source callbacks, never Java calls.

    Calls are returned as symbolic events. This finite interpreter has no heap,
    dispatch, method invocation, I/O, GL or native execution capability.
    """
    method, _, ops = body(raw, slot)
    check(method['access'] & 8, 'Static callback Source required')
    bypc = {o['pc']:i for i,o in enumerate(ops)}
    stack, events, visited = [], [], 0
    cursor = 0
    while cursor < len(ops):
        visited += 1
        check(visited <= 256, 'Finite Source branch bound')
        op = ops[cursor]
        oc, operand = op['opcode'], op['operand']
        if oc in (21,25,26,27,28,29,42,43,44,45):
            stack.append(copy.deepcopy(bindings[operand['Local']]))
        elif 2 <= oc <= 8:
            stack.append(oc-3)
        elif oc in (16,17):
            stack.append(operand['Immediate'])
        elif oc == 178:
            stack.append(dict(enum=raw.member(operand['Constant'])))
        elif oc == 96:
            right, left = stack.pop(), stack.pop()
            check(type(left) is int and type(right) is int, 'Constant integer index addition')
            stack.append(left+right)
        elif oc in (153,154,159,160):
            if oc in (153,154):
                value = stack.pop()
                take = (value == 0) if oc == 153 else (value != 0)
            else:
                right, left = stack.pop(), stack.pop()
                take = (left == right) if oc == 159 else (left != right)
            if take:
                cursor = bypc[operand['Branch']]
                continue
        elif oc == 167:
            cursor = bypc[operand['Branch']]
            continue
        elif oc in (184,185):
            member = symbol(raw, op)['Method']
            count = len(arguments(member['descriptor']))
            args = stack[-count:] if count else []
            if count:
                del stack[-count:]
            check(member['descriptor'].endswith(')V'), 'Only symbolic void events')
            if oc == 185:
                receiver = stack.pop()
                check(receiver == 'controlled-index-consumer' and member['owner'] == 'it/unimi/dsi/fastutil/ints/IntConsumer'
                      and member['name'] == 'accept', 'Only original index consumer event')
            else:
                check(member['owner'] == RS, 'Only original RenderSystem state events')
            events.append(dict(PC=op['pc'], member=member, arguments=copy.deepcopy(args)))
        elif oc == 177:
            check(not stack, 'Balanced Source callback operands')
            return events
        else:
            raise ValueError('Unadmitted finite state Source opcode '+str(oc))
        cursor += 1
    raise ValueError('Void Source callback return required')


def _default_fields(raw):
    slot = named(raw, '<init>', '()V')
    _, _, ops = body(raw, slot)
    pairs = []
    for left, right in zip(ops, ops[1:]):
        if (left['opcode'],right['opcode']) == (178,181):
            pairs.append(dict(get_PC=left['pc'], put_PC=right['pc'], source=raw.member(left['operand']['Constant']),
                              field=raw.member(right['operand']['Constant'])))
    check(len(pairs) == 13, 'Exact thirteen CompositeState defaults')
    return {p['field']['name']:p for p in pairs}, proof(raw,slot, [o for o in ops if o['opcode'] in (178,181)])


def project(raw_classes, shader_model, uniform_adapter_model, *, profile=PROFILE,
            resource_epoch='original-pack', transform_chain=()):
    """Pure immutable original-byte input -> symbolic Vulkan pipeline recipe."""
    check(profile == PROFILE, 'Exact original GUI pipeline Source profile')
    check(set(raw_classes) == set(CLASS_IDENTITIES), 'Closed finite Class input set')
    for name, expected in CLASS_IDENTITIES.items():
        check(type(raw_classes[name]) is bytes and digest(raw_classes[name]) == expected, 'Changed original Class: '+name)
    check(canonical(shader_model) == SHADER_MODEL_CANONICAL, 'Unchanged maintained664 Source model required')
    check(canonical(uniform_adapter_model) == UNIFORM_MODEL_CANONICAL, 'Unchanged maintained676 uniform adapter model required')
    check(not transform_chain, 'Only original untransformed GUI profile admitted')
    check(type(resource_epoch) is str and bool(resource_epoch), 'Explicit resource-pack/reload epoch')
    sources = {n:I.Source(b) for n,b in raw_classes.items()}
    check(all(r.name == n for n,r in sources.items()), 'Class/archive identity')
    gui = shader_model['programs']['rendertype_gui']
    check(gui['samplers'] == [] and gui['vertex_format']['stride'] == 16 and gui['uniform_block']['size'] == 144,
          'Original untextured POSITION_COLOR and basic std140 contract')
    check(shader_model['source_context'] == uniform_adapter_model['namespace'], 'Client Source epoch/domain join')
    gfh, gfg = sources['gfh'], sources['gfg']
    gui_init, gui_ops = field_initialization(gfh,'bU')
    instructions = gui_init['instructions']
    check(instructions[0]['symbol'] == dict(StringUtf16=[103,117,105]), 'Original GUI field name')
    statics = [o['symbol']['Field'] for o in instructions if o['opcode'] == 178]
    check([(x['owner'],x['name']) for x in statics] == [('fbg','f'),('fbn$c','h'),('gfh','af'),('gfh','h'),('gfh','ay')],
          'Original GUI format/mode/shader/transparency/depth selection')
    defaults, default_proof = _default_fields(sources['gfh$b$a'])
    check({k:defaults[k]['source']['name'] for k in ('d','e','k','i')} == dict(d='ay',e='au',k='aA',i='aG'),
          'Original LEQUAL/CULL/COLOR_DEPTH_WRITE/MAIN_TARGET defaults')
    # Each override setter must really store its parameter into the matching field.
    setters = []
    for desc, field in [('Lgfg$m;','b'),('Lgfg$p;','c'),('Lgfg$d;','d')]:
        slot = named(sources['gfh$b$a'],'a','('+desc+')Lgfh$b$a;')
        _,_,ops = body(sources['gfh$b$a'],slot)
        stores = [sources['gfh$b$a'].member(o['operand']['Constant']) for o in ops if o['opcode'] == 181]
        check(len(stores) == 1 and stores[0]['name'] == field, 'Source builder setter stores exact component')
        setters.append(proof(sources['gfh$b$a'],slot))
    shader_init,_ = field_initialization(gfg,'af')
    shader_handle,_ = callback(gfg,shader_init)
    check((shader_handle['owner'],shader_handle['name'],shader_handle['descriptor']) == ('ges','ap','()Lgfn;'),
          'Original GUI shader Supplier handle')
    getter_slot = named(sources['ges'],'ap','()Lgfn;')
    _,_,get_ops = body(sources['ges'],getter_slot)
    check([(o['opcode'],sources['ges'].member(o['operand']['Constant'])['name'] if o['opcode']==178 else None)
           for o in get_ops] == [(178,'aQ'),(176,None)], 'GUI shader getter publication agrees with664')
    check(gui['vertex_format']['preload']['publication_field']['name'] == 'aQ', 'ges preload exact program identity')
    transparency,_ = field_initialization(gfg,'h')
    setup_handle,_ = callback(gfg,transparency,0)
    clear_handle,_ = callback(gfg,transparency,1)
    check(setup_handle['owner'] == clear_handle['owner'] == 'gfg', 'Original transparency callback owner')
    blend_slot = named(gfg,setup_handle['name'],setup_handle['descriptor'])
    blend = static_effects(gfg,blend_slot,{})
    check([x['member']['name'] for x in blend] == ['enableBlend','blendFuncSeparate'], 'GUI separate blend setup')
    factors = [x['enum']['name'] for x in blend[1]['arguments']]
    check(factors == ['SRC_ALPHA','ONE_MINUS_SRC_ALPHA','ONE','ONE_MINUS_SRC_ALPHA'], 'Exact separate RGB/alpha factors')
    depth_init,depth_ops = field_initialization(gfg,'ay')
    check(any(o['opcode']==17 and o['operand']['Immediate']==515 for o in depth_ops), 'Original LEQUAL constant515')
    depth_slot = named(sources['gfg$d'],'b','(I)V')
    depth = static_effects(sources['gfg$d'],depth_slot,{0:515})
    check([(x['member']['name'],x['arguments']) for x in depth] == [('enableDepthTest',[]),('depthFunc',[515])],
          'Original non-ALWAYS depth branch')
    cull_init,cull_ops = field_initialization(gfg,'au')
    mask_init,mask_ops = field_initialization(gfg,'aA')
    check([o['opcode'] for o in cull_ops] == [187,89,4,183,179], 'Original CULL true constructor')
    check([o['opcode'] for o in mask_ops] == [187,89,4,4,183,179], 'Original COLOR_DEPTH_WRITE true/true constructor')
    cull_slot = named(sources['gfg$c'],'b','(Z)V')
    mask_slot = named(sources['gfg$q'],'b','(ZZ)V')
    shard_constructors = {name:proof(sources[name],0) for name in ('gfg$c','gfg$d','gfg$q')}
    for name,descriptor in [('gfg$c','(Z)V'),('gfg$d','(I)V'),('gfg$q','(ZZ)V')]:
        handle,_ = callback(sources[name],shard_constructors[name],0)
        check((handle['owner'],handle['name'],handle['descriptor']) == (name,'b',descriptor),
              'First constructor Runnable is exact setup callback')
    cull = static_effects(sources['gfg$c'],cull_slot,{0:1})
    mask = static_effects(sources['gfg$q'],mask_slot,{0:1,1:1})
    check(cull == [] and mask == [], 'True default shard setup preserves effective cull/write masks')
    quads,quad_ops = field_initialization(sources['fbn$c'],'h')
    check(any(symbol(sources['fbn$c'],o)==dict(StringUtf16=[81,85,65,68,83]) for o in quad_ops), 'Original QUADS enum')
    index_init,_ = field_initialization(sources[RS],'sharedSequentialQuad')
    ih,_ = callback(sources[RS],index_init)
    index_slot = named(sources[RS],ih['name'],ih['descriptor'])
    index_effects = static_effects(sources[RS],index_slot,{0:'controlled-index-consumer',1:0})
    indices = [x['arguments'][0] for x in index_effects]
    check(indices == [0,1,2,2,3,0], 'Actual sequential quad index generator')
    render_slot = named(gfh,'a','(Lfbh;)V')
    _,_,render_ops = body(gfh,render_slot)
    check([(o['pc'],symbol(gfh,o)['Method']['name']) for o in render_ops if o['opcode'] in (182,184)] ==
          [(1,'a'),(5,'a'),(9,'b')], 'RenderType setup/draw/clear source order')
    scissor_slot = named(sources['fhz'],'a','(Lfms;)V')
    _,_,scissor_ops = body(sources['fhz'],scissor_slot)
    calls = [(o['pc'], symbol(sources['fhz'],o)['Method']) for o in scissor_ops if o['opcode'] in (182,184)]
    check(calls[0][0] == 1 and calls[0][1]['name'] == 'h', 'Scissor flushIfManaged before state change')
    check([(pc,c['name']) for pc,c in calls if c['owner']==RS] == [(89,'enableScissor'),(95,'disableScissor')],
          'Actual nullable-scissor branches')
    composite_ctor = proof(sources['gfh$a'],0,[o for o in body(sources['gfh$a'],0)[2] if o['opcode'] in (186,183)])
    composite_links = []
    for ordinal,expected in [(0,'a'),(1,'b')]:
        handle,_ = callback(sources['gfh$a'],composite_ctor,ordinal)
        target_slot = named(sources['gfh$a'],handle['name'],handle['descriptor'])
        target_proof = proof(sources['gfh$a'],target_slot)
        consumer,_ = callback(sources['gfh$a'],target_proof,0,expected_kind=5)
        check((consumer['owner'],consumer['name'],consumer['descriptor']) == ('gfg',expected,'()V'),
              'Composite setup/clear forEach binds corresponding original state method')
        composite_links.append(target_proof)
    replay = [proof(gfh,render_slot),proof(sources['gfg'],named(sources['gfg'],'a','()V')),
              proof(sources['gfg'],named(sources['gfg'],'b','()V')),
              proof(sources['gfh$a'],6),proof(sources['gfh$a'],7),
              proof(sources['gfh$b'],0,[o for o in body(sources['gfh$b'],0)[2] if o['opcode'] in (180,184)]),
              proof(sources['fbe'],3),proof(sources['fbe'],4),proof(sources['fbl'],9),proof(sources['fbl'],10),proof(sources['fbl'],14)]
    proofs = dict(GUI_creation=gui_init,Composite_defaults=default_proof,setters=setters,
        shader=shader_init,shader_getter=proof(sources['ges'],getter_slot),transparency=transparency,
        blend_setup=proof(gfg,blend_slot),blend_clear=proof(gfg,named(gfg,clear_handle['name'],clear_handle['descriptor'])),
        depth=depth_init,depth_setup=proof(sources['gfg$d'],depth_slot),cull=cull_init,
        cull_setup=proof(sources['gfg$c'],cull_slot),mask=mask_init,mask_setup=proof(sources['gfg$q'],mask_slot),
        shard_constructors=shard_constructors,Composite_constructor_links=composite_ctor,
        Composite_setup_clear= composite_links,
        QUADS=quads,index_buffer=index_init,index_generator=proof(sources[RS],index_slot),
        scissor=proof(sources['fhz'],scissor_slot),scissor_flush_if_managed=proof(sources['fhz'],4),
        viewport=proof(sources[RS],named(sources[RS],'viewport','(IIII)V')),replay=replay)
    model = dict(schema='original_GUI_pipeline_Source_v1',profile=PROFILE,source_only=True,
        original_client_jar_SHA256=CLIENT_JAR_SHA256,
        Source_epoch=shader_model['source_context']['source_epoch_sha256'],client_namespace=dict(
            side='client',type_capacity=123645,field_capacity=236692,Object_array=64876,machine_domain_joined=False),
        Class_identities=copy.deepcopy(CLASS_IDENTITIES),Source_proofs=proofs,
        upstream=dict(shader_model_canonical_SHA256=SHADER_MODEL_CANONICAL,
            uniform_adapter_model_canonical_SHA256=UNIFORM_MODEL_CANONICAL,
            uniform_layout_tag=uniform_adapter_model['uniform_layout_tag']),
        resource_epoch=resource_epoch,transform_chain=[],
        program=dict(name='rendertype_gui',uniform667_local_ID=1,vertex_stride=16,
            attributes=copy.deepcopy(gui['vertex_format']['attributes']),std140_bytes=144,
            descriptor=dict(set=0,binding=0,kind='uniform_buffer'),samplers=[],
            source_color_discard='Original fragment discards zero final alpha; shader functions unchanged'),
        topology=dict(original='QUADS',Vulkan='VK_PRIMITIVE_TOPOLOGY_TRIANGLE_LIST',
            generated_quad_indices=indices,source_vertex_group=4,primitive_restart='inherited; first finite profile requires known disabled',
            indices_must_come_from_current_mesh_or_proved_sequential_buffer=True),
        forced_state=dict(blend_enable=True,src_color_factor='VK_BLEND_FACTOR_SRC_ALPHA',
            dst_color_factor='VK_BLEND_FACTOR_ONE_MINUS_SRC_ALPHA',src_alpha_factor='VK_BLEND_FACTOR_ONE',
            dst_alpha_factor='VK_BLEND_FACTOR_ONE_MINUS_SRC_ALPHA',depth_test=True,depth_compare='VK_COMPARE_OP_LESS_OR_EQUAL'),
        inherited_state=dict(color_blend_op='not set by GUI transparency setup',alpha_blend_op='not set by GUI transparency setup',
            color_write_mask='COLOR_DEPTH_WRITE true/true setup makes no colorMask call',
            depth_write='COLOR_DEPTH_WRITE true/true setup makes no depthMask call',
            cull_enable='CULL true setup makes no enableCull call',cull_face='not set by this GUI setup',
            front_face='not set by this GUI setup',logic_op='not established by the selected finite state callbacks',
            stencil='not established by selected GUI shard setup',viewport='global dynamic RenderSystem.viewport',
            scissor='global dynamic GuiGraphics/RenderSystem state; may be enabled or disabled',
            primitive_restart='not set by selected GUI state callbacks'),
        replay_contract=dict(order=['RenderType.setupRenderState','BufferUploader draw/replay','gfn18 default uniforms',
            'gfn.apply','VertexBuffer indexed draw','gfn.clear','RenderType.clearRenderState'],
            state_capture='on genuine render-thread replay, not at arbitrary off-thread enqueue; preserve setup/draw/clear ordering',
            matrix_and_color='Unmodified676 scalar capture into667 ABI1; no default values, transpose or coordinate correction',
            scissor_change='GuiGraphics.applyScissor first invokes flushIfManaged; keep managed condition and prior geometry boundary',
            scissor_formula='GL x=int(left*scale), y=int(framebufferHeight-bottom*scale), w=max(0,int(width*scale)), h=max(0,int(height*scale)); Java double-to-int narrowing',
            scissor_stack_intersection='caller must supply effective ScreenRectangle; stack push/pop/intersection not implemented here',
            viewport_dimensions_origin='setter Code/PC bound; exact caller/window resize dimensions chain still unclosed',
            source_sampler_or_texture_state_calls_are_delivery_runtime=False),
        target_requirements=dict(color='logical current framebuffer color attachment; no synthetic clear in GUI recipe',
            color_LOAD='Destination RGB and alpha participate in blending; require defined prior content or source-authorized clear',
            depth='Matching logical depth attachment and defined contents required for actual LEQUAL test; cannot replace with depth-off',
            depth_LOAD='Preserve source depth ordering/content; no per-GUI fresh depth clear inferred',
            ownership='public lower child/frame/RecordGuard and resource generations; no opaque-field access'),
        coordinate_boundary=dict(pipeline_admitted=False,matrix_modified=False,shader_expression_modified=False,
            viewport_Y_policy='unresolved target logical origin; choose exactly once with proven winding/scissor mapping',
            clip_Z_policy='unresolved: default Vulkan clipping differs from original GL; require enabled EXT_depth_clip_control or separately admitted derived projection profile',
            front_face_after_viewport='requires actual target orientation/winding proof; no inferred CCW constant'),
        required_runtime_work=['source-bound original client AOT entries/callbacks and registered root scopes',
            'complete render journal with known inherited state, FIFO replay and epoch/sequence checks',
            'logical target/color/depth resource issuer and defined content/LOAD proof',
            'vertex/index byte leases, transient uploads, UBO descriptors and completion retirement',
            'coordinate/viewport/scissor/cull orientation and clip-depth admission',
            'GUI-specific ASM pipeline/record-only renderer; existing647 blit is incompatible',
            'source Window.flip owns eventual submission/presentation, not this Source recipe'],
        actual_Class_domain=False,AOT_callbacks_available=False,ASM_generated=False,
        Vulkan_pipeline_created=False,original_Java_adapter=False,full_game_ready=False,
        primary_contracts=[
            dict(url='https://docs.vulkan.org/refpages/latest/refpages/source/VkPipelineColorBlendAttachmentState.html',scope='Separate color and alpha factors/ops and component write mask'),
            dict(url='https://docs.vulkan.org/refpages/latest/refpages/source/VkPipelineDepthStencilStateCreateInfo.html',scope='Independent depth test/write/compare and stencil state'),
            dict(url='https://docs.vulkan.org/refpages/latest/refpages/source/VkViewport.html',scope='Viewport and negative-height orientation require explicit policy'),
            dict(url='https://docs.vulkan.org/refpages/latest/refpages/source/VkPipelineViewportDepthClipControlCreateInfoEXT.html',scope='negativeOneToOne requires enabled depthClipControl feature')])
    model['cache_key'] = canonical(model)
    return model


def _checked_model(model):
    value = copy.deepcopy(model)
    key = value.pop('cache_key')
    check(key == canonical(value) and model['profile'] == PROFILE, 'Whole GUI Source model identity')
    check(model['upstream']['shader_model_canonical_SHA256'] == SHADER_MODEL_CANONICAL
          and model['upstream']['uniform_adapter_model_canonical_SHA256'] == UNIFORM_MODEL_CANONICAL,
          'Maintained shader/uniform Source identities')
    expected_forced = dict(blend_enable=True,src_color_factor='VK_BLEND_FACTOR_SRC_ALPHA',
        dst_color_factor='VK_BLEND_FACTOR_ONE_MINUS_SRC_ALPHA',src_alpha_factor='VK_BLEND_FACTOR_ONE',
        dst_alpha_factor='VK_BLEND_FACTOR_ONE_MINUS_SRC_ALPHA',depth_test=True,depth_compare='VK_COMPARE_OP_LESS_OR_EQUAL')
    check(model['forced_state'] == expected_forced and model['program']['name'] == 'rendertype_gui'
          and model['program']['vertex_stride'] == 16 and model['program']['std140_bytes'] == 144
          and model['program']['samplers'] == [] and model['topology']['generated_quad_indices'] == [0,1,2,2,3,0],
          'Original GUI forced state and interface cannot be caller-rehashed into another profile')
    check(model['actual_Class_domain'] is False and model['AOT_callbacks_available'] is False
          and model['Vulkan_pipeline_created'] is False and model['full_game_ready'] is False,
          'Source model cannot grant runtime readiness')


def resolve_reference(model, inherited):
    """Logical-state example only; it cannot authenticate a runtime journal."""
    _checked_model(model)
    required = {'color_blend_op','alpha_blend_op','color_write_mask','depth_write','cull_enable',
                'cull_face','front_face','logic_op_enable','stencil_test','viewport','scissor',
                'resource_epoch','state_epoch','draw_sequence','replay_thread_verified','primitive_restart'}
    check(type(inherited) is dict and set(inherited) == required, 'Every inherited state must be explicit, with no extra inferred defaults')
    check(inherited['resource_epoch'] == model['resource_epoch'], 'Stale resource/reload epoch')
    check(all(type(inherited[k]) is int and inherited[k] > 0 for k in ('state_epoch','draw_sequence')), 'Positive logical state/draw generations')
    check(inherited['replay_thread_verified'] is True, 'Genuine replay-thread evidence required by future runtime')
    for field in ('depth_write','cull_enable','logic_op_enable','stencil_test','primitive_restart'):
        check(type(inherited[field]) is bool, 'Typed boolean state: '+field)
    check(inherited['logic_op_enable'] is False and inherited['stencil_test'] is False, 'Finite first GUI profile requires known-disabled logic/stencil')
    check(inherited['primitive_restart'] is False, 'Known-disabled primitive restart required')
    check(inherited['color_blend_op'] == inherited['alpha_blend_op'] == 'ADD', 'Finite first GUI profile requires known ADD equations')
    mask = inherited['color_write_mask']
    check(type(mask) is list and len(mask) == 4 and all(type(v) is bool for v in mask), 'Four explicit color mask lanes')
    check(inherited['cull_face'] == 'BACK' and inherited['front_face'] in ('CW','CCW'), 'Finite logical cull/front-face state')
    viewport = inherited['viewport']
    check(type(viewport) is list and len(viewport)==4 and all(type(v) is int for v in viewport), 'Explicit raw GL viewport integer rectangle')
    check(viewport[2] > 0 and viewport[3] > 0 and all(-(1<<31)<=v<(1<<31) for v in viewport), 'Finite nonempty viewport')
    scissor = inherited['scissor']
    check(type(scissor) is dict and set(scissor)=={'enabled','rectangle'} and type(scissor['enabled']) is bool, 'Explicit scissor enable/rectangle')
    rect = scissor['rectangle']
    check(type(rect) is list and len(rect)==4 and all(type(v) is int and -(1<<31)<=v<(1<<31) for v in rect)
          and rect[2]>=0 and rect[3]>=0, 'Explicit finite scissor rectangle; zero area remains zero')
    state = copy.deepcopy(model['forced_state'])
    state.update(color_blend_op='VK_BLEND_OP_ADD',alpha_blend_op='VK_BLEND_OP_ADD',
        color_write_mask=sum((1<<i) for i,b in enumerate(mask) if b),depth_write=inherited['depth_write'],
        cull_mode='VK_CULL_MODE_BACK_BIT' if inherited['cull_enable'] else 'VK_CULL_MODE_NONE',
        logical_front_face=inherited['front_face'],primitive_restart=False)
    return dict(reference_only=True,reference_state=state,raw_GL_viewport=copy.deepcopy(viewport),
        raw_GL_scissor=copy.deepcopy(scissor),state_epoch=inherited['state_epoch'],draw_sequence=inherited['draw_sequence'],
        GPU_coordinate_state_resolved=False,runtime_journal_authenticated=False,
        actual_Class_domain=False,ASM_generated=False,Vulkan_pipeline_created=False,full_game_ready=False)


def java_d2i(value):
    check(type(value) in (int,float), 'Numeric Java double input')
    if math.isnan(value):
        return 0
    if value >= 2147483647:
        return 2147483647
    if value <= -2147483648:
        return -2147483648
    return int(value)


def scissor_reference(model, effective_rectangle, framebuffer_height, gui_scale):
    """Original logical formula only; no Vulkan row/origin conversion is claimed."""
    _checked_model(model)
    check(type(effective_rectangle) is list and len(effective_rectangle)==4
          and all(type(v) is int and -(1<<31)<=v<(1<<31) for v in effective_rectangle), 'Explicit original getter values left/bottom/width/height')
    check(type(framebuffer_height) is int and 0<framebuffer_height<(1<<31), 'Explicit framebuffer height')
    check(type(gui_scale) in (int,float) and math.isfinite(gui_scale) and gui_scale>0, 'Finite positive GUI scale')
    # Values are the actual fms.d/c/g/h getter results, not a guessed top+height.
    # Computing the effective stack intersection/getters remains a future AOT task.
    left,bottom,width,height = effective_rectangle
    return dict(raw_GL_rectangle=[java_d2i(left*gui_scale),java_d2i(framebuffer_height-bottom*gui_scale),
                max(0,java_d2i(width*gui_scale)),max(0,java_d2i(height*gui_scale))],
                reference_only=True,ScreenRectangle_stack_resolved=False,Vulkan_coordinates_resolved=False)


def artifact(path):
    p=Path(path).resolve(strict=True)
    with p.open('rb') as stream:
        sha=hashlib.file_digest(stream,'sha256').hexdigest()
    return dict(path=str(p),digest=dict(size=p.stat().st_size,sha256=sha))


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--client-jar',type=Path,required=True)
    parser.add_argument('--shader-model',type=Path,required=True)
    parser.add_argument('--uniform-adapter-model',type=Path,required=True)
    parser.add_argument('--resource-epoch',default='original-pack')
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args()
    out=args.output.resolve()
    check(not out.exists() and any(out.is_relative_to(ROOT/n) for n in ('.boom','target','dist')), 'Fresh ignored output required')
    inputs=[artifact(p) for p in (args.client_jar,args.shader_model,args.uniform_adapter_model,Path(__file__),S.__file__,I.__file__)]
    check(inputs[0]['digest']['sha256']==CLIENT_JAR_SHA256,'Locked original client JAR')
    with zipfile.ZipFile(args.client_jar) as archive:
        classes={n:archive.read(n+'.class') for n in CLASS_IDENTITIES}
    model=project(classes,json.loads(args.shader_model.read_bytes()),json.loads(args.uniform_adapter_model.read_bytes()),
                  resource_epoch=args.resource_epoch)
    for item in inputs:
        check(artifact(item['path'])==item,'Source changed during projection')
    out.mkdir(parents=True)
    with (out/'model.json').open('x',encoding='utf8',newline='\n') as stream:
        json.dump(model,stream,indent=2);stream.write('\n')
    verdict=dict(verified=True,source_only=True,profile=PROFILE,model=artifact(out/'model.json'),
        inputs=inputs,inputs_before_after_equal=True,actual_Class_domain=False,AOT_callbacks_available=False,
        ASM_ML_LINK_Native_GPU_Guest_Git=False,full_game_ready=False)
    with (out/'verification.json').open('x',encoding='utf8',newline='\n') as stream:
        json.dump(verdict,stream,indent=2);stream.write('\n')
    print(json.dumps(dict(verified=True,model=verdict['model'],verification=artifact(out/'verification.json'),
                          actual_Class_domain=False,Vulkan_pipeline_created=False)))


if __name__=='__main__':
    main()
