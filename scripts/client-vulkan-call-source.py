"""Validate finite original client render-call sources; emit no runtime code.

All Java input data is explicit. The project API parses Class/Code/CP and returns
source admission plus blocked runtime requirements. Existing native components
are not promoted to an original Java adapter by caller-provided ready flags.
"""
import argparse
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import sys
import zipfile

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
PROFILE = 'minecraft-1.21.1-client-blit-source-v1'
CLIENT_INPUT = 'b3f1a34097ddbff273a5e504066309fb8e2afe17a65d74a159a47350f4913fef'
CLIENT_CLASSES = '6df5b371a7e78fff642322cb171d1a7ac8cac2e0af2134e8bcdeb331281effd3'
CLIENT_JAR = '499f6897d1837516680f3114072d8106e11c9adcd933fe5cf051b551089b0c99'
CLIENT_JDK = '4517cf55e0f8ac67a621f5bf29769c3b11f40db2e73b95881b0081c8f4b48348'
# Canonical projections from the locked original catalogue and source audit.
# These finite-profile fingerprints protect numeric identities in a small
# retained source subset, without needing old candidate ZIPs/objects at replay.
CLASS_SUBSET = 'dc6d8eb5730fecac08a076939e16dcaa4b9f83360c2106ca93f575eb56fd5e71'
METHOD_SELECTION = '9d3e847afe4f1c8e0bccc83e123a9dcc7e7517fe3c40279cb6947f98b2545cc3'
CHAIN_SELECTION = '3e0a0a4609aed3ff6017a11537ffe46afb029cdae9a5f2d628ebeb901d4dd30e'
DRAW_CONTRACT = '2742829bd7e04ff3cc4b3b5dda8fadf5fd728c7ff9f966af5a84022a52b6e9a8'
RS = 'com/mojang/blaze3d/systems/RenderSystem'
GM = 'com/mojang/blaze3d/platform/GlStateManager'
SHADER_CLASSES = dict(draw='ezv', formats='fbg', elements='fbo', numeric_types='fbo$a',
                      render_system=RS, topology_modes='fbn$c')
REQUIREMENTS = {
    'client_image_namespace': 'A selected, linked client-domain graph and actual metadata/Frame/module admission.',
    'window_source_sites': 'Original Window/GLFW operation-site admission; current638 sites are internal IDs0.',
    'callback_AOT_and_roots': 'Real client interface dispatchers, closure protocol and registered130-cell VM roots.',
    'NO_API_and_capability_effects': 'Source adaptation of context creation, complete capability/TLS/query consumers; no fake GLCaps.',
    'logical_resource_and_texture_lease': 'ASM generation-checked original attachment/buffer/program registry and public borrowed texture lease.',
    'record_only_current_frame': 'Public current-frame record-only blit; original Window.flip owns the later single submit/present.',
    'destination_LOAD_alpha': 'Actual destination content/layout/alpha proof without the647 controlled initialization clear.',
    'other_UI_programs': 'Seven other preloaded UI program interfaces and source-derived shader/state support.',
    'automatic_startup': 'Automatic source/resource/shader cache preparation and client link in the launcher build session.',
}


def require(value, message):
    if not value:
        raise ValueError(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def canonical_digest(value):
    return sha(json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode())


def _module(name, file):
    spec = importlib.util.spec_from_file_location(name, ROOT/'scripts'/file)
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


IR = _module('client_vulkan_original_Class_reader', 'verify-translation-ir.py')
SH = _module('client_vulkan_original_shader_rules', 'vulkan-shader-source.py')


def default_policy():
    """Requirements for a future source adapter, not existing647 capabilities."""
    return dict(program='blit_screen', sampler='nearest-clamp-base-level', texture_format='RGBA8_UNORM',
                source_row0='GL-logical-bottom', negative_height_viewport=True,
                color_write_mask=[True, True, True, False], depth_test=False, depth_write=False,
                blend=False, source_disable_blend_argument=True, destination_load='preserve-existing-RGBA',
                clear_destination=False, record_only=True, present_boundary='Window.flipFrame',
                opaque_lower_access=False)


def _namespace(ns):
    require(type(ns) is dict and ns.get('schema') == 'client_vulkan_source_namespace_v1', 'Explicit source namespace required')
    require(ns.get('side') == 'client' and ns.get('input_fingerprint') == CLIENT_INPUT, 'Client namespace differs; server IDs cannot be aliased')
    require(ns.get('classes_sha256') == CLIENT_CLASSES and ns.get('client_jar_sha256') == CLIENT_JAR, 'Locked client Class/JAR authority differs')
    require((ns.get('class_capacity'), ns.get('method_capacity'), ns.get('type_capacity'), ns.get('field_capacity')) ==
            (60279, 601772, 123645, 236692), 'Client runtime capacities differ')
    require(ns.get('Object_array') == dict(id=64876, descriptor='[Ljava/lang/Object;', defining_loader='bootstrap', component=4591),
            'Client Object[] identity differs; server58257 is not a client array')
    for key in ('jdk_fingerprint', 'source_epoch_sha256'):
        require(type(ns.get(key)) is str and re.fullmatch('[0-9a-f]{64}', ns[key]), 'Complete source epoch/JDK fingerprint required')
    require(ns['source_epoch_sha256'] == CLIENT_INPUT, 'Source epoch differs from the client input')
    require(ns['jdk_fingerprint'] == CLIENT_JDK, 'Original client JDK source fingerprint differs')
    b = ns.get('bootstrap_source_comparison', {})
    require((b.get('common'), b.get('Class_SHA_differences'), b.get('ID_or_declared_method_ID_differences')) == (16913, 0, 0),
            'Explicit bootstrap source comparison required')
    require(b.get('machine_equivalence_claimed') is False, 'Equal bootstrap source is not whole-machine equivalence')


def _edges(source, code):
    calls = []
    for op in IR.stream(code):
        if op['opcode'] in (182, 183, 184, 185):
            cp = op['operand']['Interface']['constant'] if op['opcode'] == 185 else op['operand']['Constant']
            calls.append(dict(PC=op['pc'], opcode=op['opcode'], constant=cp, target=source.member(cp)))
    return calls


def _integer(op, source):
    if 2 <= op['opcode'] <= 8:
        return op['opcode']-3
    if op['opcode'] in (16, 17):
        return op['operand']['Immediate']
    if op['opcode'] in (18, 19):
        symbol = source.symbol(op['operand']['Constant'])
        require('Int' in symbol, 'Original integral Window hint required')
        return symbol['Int']
    raise ValueError('Original Window hint operand is not a constant')


def _edge_key(edge):
    return {key: edge[key] for key in ('PC', 'opcode', 'constant', 'target')}


def class_subset_digest(rows):
    """Path-independent original numeric identity/declaration projection."""
    keys = ('id', 'origin', 'name', 'access', 'superclass', 'interfaces', 'fields', 'method_ids')
    return canonical_digest(sorted([{k: row[k] for k in keys} for row in rows], key=lambda r: r['id']))


def _shader(inputs, raw_classes, blit):
    require(type(inputs) is dict and set(inputs) == {'model', 'program', 'vertex', 'fragment', 'classes'}, 'Complete explicit shader inputs required')
    model = inputs['model']
    require(model.get('profile') == SH.PROFILE and canonical_digest(model.get('draw')) == DRAW_CONTRACT,
            'Closed original641 draw contract/profile required')
    require(model['draw']['Code']['sha256'] == blit['Code_SHA256'], 'Original blit/shader Code join differs')
    require(set(inputs['classes']) == set(SHADER_CLASSES), 'Complete original shader Class set required')
    for role, name in SHADER_CLASSES.items():
        raw = inputs['classes'][role]
        require(type(raw) is bytes and sha(raw) == model['draw']['classes'][role]['sha256'], 'Shader original Class identity differs: '+role)
        require(IR.Source(raw).name == name, 'Shader Class name differs: '+role)
        if name in raw_classes:
            require(raw_classes[name] == raw, 'Shader/call source Class bytes disagree')
    expected = SH.project(inputs['program'], inputs['vertex'], inputs['fragment'], model['draw'])
    require(expected == model, 'Source shader model/interface/arithmetic differs')
    return copy.deepcopy(model)


def _site_role(target):
    owner, name = target['owner'], target['name']
    if owner == 'org/lwjgl/opengl/GL' or owner.endswith('GLCapabilities'):
        return 'capability_source_effect', ['NO_API_and_capability_effects']
    if owner == 'org/lwjgl/glfw/GLFW':
        if name == 'glfwSwapBuffers':
            return 'single_original_frame_present', ['record_only_current_frame', 'window_source_sites']
        if 'Callback' in name:
            return 'original_callback_registration', ['callback_AOT_and_roots', 'window_source_sites']
        return 'original_window_call', ['window_source_sites', 'NO_API_and_capability_effects']
    if owner.startswith('org/lwjgl/opengl/'):
        return 'original_GL_semantics', ['logical_resource_and_texture_lease', 'record_only_current_frame']
    if owner == GM or owner in ('gfn', 'fbe', 'fbl'):
        return 'original_render_state_or_resource', ['logical_resource_and_texture_lease', 'destination_LOAD_alpha', 'record_only_current_frame']
    return 'ordinary_Java_dependency', ['client_image_namespace']


def project(namespace, class_rows, raw_classes, method_specs, finite_chain, shader_inputs, *,
            profile=PROFILE, policy=None, transform_chain=(), resource_epoch='original-pack'):
    """Pure argument-driven source admission. It never grants runtime readiness.

    class_rows are the declared rows from the verified original client catalogue;
    the CLI binds that entire table's digest. Numeric IDs are checked against
    those rows, not reconstructed from names or shifted from a server namespace.
    """
    require(profile == PROFILE, 'Unsupported finite client Vulkan source profile')
    _namespace(namespace)
    policy = default_policy() if policy is None else policy
    require(policy == default_policy(), 'Unsupported sampler/state/LOAD/alpha/frame profile')
    require(type(resource_epoch) is str and 0 < len(resource_epoch) <= 256 and '\0' not in resource_epoch, 'Explicit resource-pack epoch required')
    require(type(class_rows) is list and type(raw_classes) is dict and 0 < len(class_rows) <= 256, 'Bounded explicit original Class inputs required')
    by_name = {}
    ids = set()
    sources = {}
    all_declared_uids = set()
    for row in class_rows:
        name, cid, origin = row['name'], row['id'], row['origin']
        require(name not in by_name and cid not in ids, 'Duplicate source Class identity')
        require(type(cid) is int and 0 <= cid < namespace['class_capacity'], 'Source Class outside client namespace')
        require(origin['loader'] == 'vanilla-application' and origin.get('source_id') and not origin.get('generated', False), 'Original application loader/source required')
        require(name in raw_classes and type(raw_classes[name]) is bytes and sha(raw_classes[name]) == origin['sha256'], 'Original Class bytes/SHA differ')
        source = IR.Source(raw_classes[name])
        require((source.name, source.access, source.parent, source.interfaces) == (name, row['access'], row['superclass'], row['interfaces']), 'Class declaration differs from original row')
        require([{k: f[k] for k in ('name', 'descriptor', 'access')} for f in source.fields] == row['fields'], 'Original field declaration differs')
        require(len(source.methods) == len(row['method_ids']), 'Declared method ordinal table differs')
        require(len(set(row['method_ids'])) == len(row['method_ids']) and all(type(uid) is int and 0 <= uid < namespace['method_capacity'] for uid in row['method_ids']), 'Client method ID table differs')
        require(not all_declared_uids.intersection(row['method_ids']), 'Duplicate original method UID across Classes')
        all_declared_uids.update(row['method_ids'])
        by_name[name], sources[name] = row, source
        ids.add(cid)
    require(set(raw_classes) == set(by_name), 'Unexpected/unbound Class bytes')
    require(class_subset_digest(class_rows) == CLASS_SUBSET, 'Finite original catalogue subset/identity differs')
    require(type(method_specs) is list and 0 < len(method_specs) <= 2048, 'Finite original method inventory required')
    admitted, by_uid, complete_calls, dynamic_sites = [], {}, 0, []
    for spec in method_specs:
        owner, slot, uid = spec['owner'], spec['declared_slot'], spec['client_method_UID']
        require(owner in sources and type(slot) is int and 0 <= slot < len(sources[owner].methods), 'Declared original method ordinal invalid')
        row, source = by_name[owner], sources[owner]
        require(spec['client_ClassID'] == row['id'] and uid == row['method_ids'][slot] and uid not in by_uid, 'Method UID/Class/ordinal differs from client catalogue')
        method = source.methods[slot]
        require((method['name'], method['descriptor'], method['access']) == (spec['name'], spec['descriptor'], spec['access']), 'Original method descriptor/access differs')
        body = source.code(method)
        code = body['bytes'] if body else b''
        code_sha = sha(code) if body else None
        require((code_sha, len(code)) == (spec['Code_SHA256'], spec['Code_bytes']), 'Original Code SHA/length differs')
        require(spec['source']['Class_SHA256'] == row['origin']['sha256'], 'Method/Class source provenance differs')
        original_calls = _edges(source, code)
        require(original_calls == [_edge_key(e) for e in spec['calls']], 'Original PC/CP/opcode/descriptor call inventory differs')
        require(spec.get('batch', {}).get('runtime_selected_or_callable', False) is False, 'Cached assembly is not runtime call admission')
        parsed = IR.descriptor(method['descriptor'])
        value = dict(owner=owner, ClassID=row['id'], method_UID=uid, declared_slot=slot, name=method['name'],
                     descriptor=method['descriptor'], access=method['access'], loader=row['origin']['loader'],
                     source_id=row['origin']['source_id'], Class_SHA256=row['origin']['sha256'], Code_SHA256=code_sha,
                     Code_bytes=len(code), source_verified=True, native_declaration=bool(method['access'] & 0x100),
                     runtime_admitted=False, raw_receiver=not bool(method['access'] & 8),
                     parameter_types=parsed['parameters'], result_type=parsed['result'],
                     raw_parameter_count=len(parsed['parameters'])+(not bool(method['access'] & 8)))
        admitted.append(value)
        by_uid[uid] = (value, original_calls)
        complete_calls += len(original_calls)
        for op in IR.stream(code):
            if op['opcode'] == 186:
                cp = op['operand']['Constant']
                symbol = source.symbol(cp)['InvokeDynamic']
                dynamic_sites.append(dict(caller_ClassID=row['id'], caller_method_UID=uid,
                    PC=op['pc'], CP=cp, opcode=186, source_bootstrap=copy.deepcopy(symbol),
                    bootstrap_arguments=[source.symbol(i) for i in symbol['arguments']],
                    source_verified=True, runtime_admitted=False,
                    requires=['client_image_namespace', 'callback_AOT_and_roots']))
    require(canonical_digest(sorted([[v['owner'], v['declared_slot']] for v in admitted])) == METHOD_SELECTION,
            'Finite original method selection differs')
    require(type(finite_chain) is list and 0 < len(finite_chain) <= 64, 'Finite source chain required')
    chain, sites, seen = [], [], set()
    for node in finite_chain:
        m = node['method']
        require(m['client_method_UID'] in by_uid, 'Chain method outside source inventory')
        value, original_calls = by_uid[m['client_method_UID']]
        require(all(m[k] == value[k] for k in ('owner', 'declared_slot', 'name', 'descriptor', 'Code_SHA256', 'Code_bytes')),
                'Chain Code/declaration provenance differs')
        require(m['client_ClassID'] == value['ClassID'], 'Chain client Class identity differs')
        expected = {e['PC']: e for e in original_calls}
        chain.append(dict(stage=node['stage'], method_UID=value['method_UID']))
        for request in node['calls']:
            pc = request['PC']
            require(pc in expected and (value['method_UID'], pc) not in seen, 'Unknown or duplicate source instruction')
            edge = expected[pc]
            require((request['opcode'], request['CP'], request['target']) == (edge['opcode'], edge['constant'], edge['target']), 'Chain PC/CP target/opcode/descriptor differs')
            seen.add((value['method_UID'], pc))
            role, needs = _site_role(edge['target'])
            target = edge['target']
            declaration = dict(exact_original_declaration_found=False, runtime_admitted=False,
                               actual_receiver_or_dispatch_target_observed=False)
            if target['owner'] in sources:
                ts = sources[target['owner']]
                slots = [i for i, tm in enumerate(ts.methods) if (tm['name'], tm['descriptor']) ==
                         (target['name'], target['descriptor'])]
                require(len(slots) <= 1, 'Duplicate original target declaration')
                if slots:
                    slot = slots[0]
                    tm, tr = ts.methods[slot], by_name[target['owner']]
                    body = ts.code(tm)
                    declaration.update(exact_original_declaration_found=True, ClassID=tr['id'],
                        method_UID=tr['method_ids'][slot], declared_slot=slot, access=tm['access'],
                        Class_SHA256=tr['origin']['sha256'], Code_SHA256=sha(body['bytes']) if body else None,
                        loader=tr['origin']['loader'], native_declaration=bool(tm['access'] & 0x100),
                        Java_Code_present=body is not None, executable_machine_entry_admitted=False)
            sites.append(dict(caller_method_UID=value['method_UID'], caller_ClassID=value['ClassID'],
                              caller_Code_SHA256=value['Code_SHA256'], caller_Class_SHA256=value['Class_SHA256'],
                              PC=pc, CP=edge['constant'], opcode=edge['opcode'], target=copy.deepcopy(edge['target']),
                              role=role, source_admitted=True, runtime_admitted=False, requires=needs,
                              source_target_declaration=declaration))
    require(canonical_digest([[v['stage'], v['method']['owner'], v['method']['declared_slot'],
                               [e['PC'] for e in v['calls']]] for v in finite_chain]) == CHAIN_SELECTION,
            'Finite original instruction selection differs')
    def selected(owner, name, descriptor):
        rows = [v for v, _ in by_uid.values() if (v['owner'], v['name'], v['descriptor']) == (owner, name, descriptor)]
        require(len(rows) == 1, 'Required original finite-profile method missing: '+owner+'.'+name)
        return rows[0]
    blit = selected('ezv', 'e', '(IIZ)V')
    require(blit['declared_slot'] == 17 and blit['Code_SHA256'] == '86295aba6ba45ceb64eecfa3a7ed5e6dc6acac6510161816aec92840ea214ae2', 'Finite original blit Code/profile differs')
    for name, desc, expected in [('a', '(II)V', '2a1b1c04b60101b1'), ('c', '(IIZ)V', '2a1b1c1db60103b1')]:
        wrapper = selected('ezv', name, desc)
        body = sources['ezv'].code(sources['ezv'].methods[wrapper['declared_slot']])
        require(body['bytes'].hex() == expected, 'Original default-true blit forwarding differs')
    window = selected('fam', '<init>', '(Lfan;Lfak;Lfaa;Ljava/lang/String;Ljava/lang/String;)V')
    require(window['Code_SHA256'] == '292f482abd2629cbc1ec95bc2b13afc4e7aa652900ce472f4b6cd40ac7e780a9', 'Original Window capability/hint source differs')
    window_stream = list(IR.stream(sources['fam'].code(sources['fam'].methods[window['declared_slot']])['bytes']))
    window_ops = {op['pc']: op for op in window_stream}
    hints = []
    expected_hints = {210: (139265, 196609), 217: (139275, 221185), 223: (139266, 3),
                      229: (139267, 2), 236: (139272, 204801), 242: (139270, 1)}
    for i, op in enumerate(window_stream):
        if op['pc'] in expected_hints:
            require(op['opcode'] == 184 and sources['fam'].member(op['operand']['Constant']) ==
                    dict(owner='org/lwjgl/glfw/GLFW', name='glfwWindowHint', descriptor='(II)V', interface=False),
                    'Original Window hint target differs')
            pair = tuple(_integer(v, sources['fam']) for v in window_stream[i-2:i])
            require(pair == expected_hints[op['pc']], 'Original Window hint value differs')
            hints.append(dict(PC=op['pc'], CP=op['operand']['Constant'], hint=pair[0], value=pair[1]))
    require(len(hints) == 6, 'Original Window hints incomplete')
    require(window_ops[431]['opcode'] == 87, 'Original GLCapabilities discarded result must remain explicit')
    require(any(s['caller_method_UID'] == window['method_UID'] and s['PC'] == 428 and s['role'] == 'capability_source_effect' for s in sites), 'Capability creation side-effect seam missing')
    flip = selected(RS, 'flipFrame', '(J)V')
    require(any(s['caller_method_UID'] == flip['method_UID'] and s['PC'] == 13 and s['role'] == 'single_original_frame_present' for s in sites), 'Original post-draw flip boundary missing')
    shader = _shader(shader_inputs, raw_classes, blit)
    require(type(transform_chain) in (tuple, list) and len(transform_chain) <= 128, 'Bounded explicit transform chain required')
    transforms = []
    for n, entry in enumerate(transform_chain):
        require(set(entry) == {'order', 'transformer', 'version', 'owner', 'input_sha256', 'output_sha256'} and entry['order'] == n,
                'Ordered transform identity required')
        require(entry['owner'] in by_name and type(entry['transformer']) is str and 0 < len(entry['transformer']) <= 128 and
                type(entry['version']) is str and 0 < len(entry['version']) <= 128, 'Transform identity or Class differs')
        original = by_name[entry['owner']]['origin']['sha256']
        require(entry['input_sha256'] == entry['output_sha256'] == original, 'Changed transformed Class needs a new source profile')
        transforms.append(copy.deepcopy(entry))
    cache = dict(profile=profile, source_epoch=namespace['source_epoch_sha256'], namespace=copy.deepcopy(namespace),
                 Classes={n: row['origin']['sha256'] for n, row in sorted(by_name.items())},
                 methods=[(v['method_UID'], v['Code_SHA256']) for v in admitted], calls=sites,
                 shader=canonical_digest(shader), transform_chain=transforms, resource_pack_epoch=resource_epoch,
                 state_and_coordinate_profile=policy)
    return dict(schema='client_vulkan_call_source_v1', profile=profile, source_verified=True,
                namespace=copy.deepcopy(namespace), namespace_key=canonical_digest(namespace), methods=admitted,
                source_Class_count=len(class_rows), source_method_count=len(admitted),
                source_edges_verified=complete_calls, finite_chain=chain, sites=sites,
                source_edge_scope='invokevirtual/invokespecial/invokestatic/invokeinterface (opcodes182..185)',
                invokedynamic_sites=dynamic_sites, transitive_runtime_closure_claimed=False,
                shader_source_model=shader, state_policy=copy.deepcopy(policy),
                window_source_effects=dict(caller_method_UID=window['method_UID'], original_hints=hints,
                    required_NO_API_hint=dict(hint=139265, value=0, applied=False), context_specific_hints_removed=False,
                    original_create_window_PC=278, original_make_context_current_PC=425,
                    original_capabilities_PC=428, discarded_result_PC=431, capability_query_PC=432,
                    capability_TLS_function_and_query_consumers_adapted=False, fake_capability_object_allowed=False),
                source_default_blit_boolean_true=True, false_blend_branch_supported=False,
                required_runtime_guards=['same real Java render thread and native owner thread', 'exact client namespace and public child/frame generation',
                    'actual bounded original texture/buffer/program resource lifetime', 'source disableBlend argument true',
                    'RGBA content/layout and preserved alpha LOAD proof; no added clear', 'single submit/present at original Window.flipFrame'],
                blocked_requirements=[dict(id=k, requirement=v, fulfilled=False) for k, v in REQUIREMENTS.items()],
                capability_requirements=dict(gateway=dict(production_callback_mask=0, current_VM_130_root_span_registered=False,
                    original_source_sites_admitted=False), resources=dict(logical_registry=False, borrowed_texture_lease=False),
                    frame=dict(record_only_bridge=False, lower_public_Snapshot768_and_FrameLease128_required=True,
                    private_owner_access=False, use_647_draw_as_Java_blit=False), capabilities=dict(fake_GLCapabilities=False,
                    discarded_return_does_not_remove_TLS_and_function_lookup_effects=True)),
                transform_chain=transforms, resource_pack_epoch=resource_epoch, cache_key=canonical_digest(cache),
                resource_cache_contract=dict(required_key_fields=['source cache key and exact client namespace',
                    'resource-pack/reload epoch', 'public device session/generation', 'logical resource kind/identity/generation',
                    'attachment content/layout/image-view generation', 'sampler/format/sample-count and LOAD/alpha policy'],
                    frame_capability='Revalidate the public child and current FrameLease token per recording; never cache a lease across frames.',
                    invalidation=['reload/transform/namespace changes', 'device lost or reopen', 'resource deletion/reallocation/content replacement',
                                  'swapchain/destination generation or layout/content-proof change'],
                    raw_Java_integer_is_not_Vk_handle=True, dynamic_registry_implemented=False),
                cache_invalidation=['Class/Code/CP/namespace/capacity changes', 'ordered transformer/version/output changes',
                    'resource-pack priority or reload epoch', 'shader/include/compiler profile and interface', 'sampler/state/row/LOAD profile'],
                runtime_admitted=False, generated_ASM=False, exported_runtime_symbols=[], actual_client_graph_linked=False,
                bootstrap_source_reuse_is_not_machine_equivalence=True, full_game_ready=False)


def artifact(path):
    p = Path(path).resolve()
    with p.open('rb') as f:
        h = hashlib.file_digest(f, 'sha256').hexdigest()
    return dict(path=str(p), digest=dict(size=p.stat().st_size, sha256=h))


def checked(ref):
    current = artifact(ref['path'])
    require(all(current['digest'][k] == ref['digest'][k] for k in ('size', 'sha256')), 'Source artifact changed: '+ref['path'])
    return Path(ref['path'])


def _read(ref):
    return json.loads(checked(ref).read_text(encoding='utf-8'))


def load_inputs(manifest):
    """Read retained small source data and locked archives, not candidate cache.

    The subset retains original catalogue rows, Code/CP inventory and a narrow
    chain. Its numeric identity projections are pinned by this finite profile.
    Historical artifact references inside its extraction provenance are records,
    not live dependencies. No candidate object/ZIP or full batch is opened.
    """
    p = Path(manifest).resolve()
    m = json.loads(p.read_text(encoding='utf-8'))
    require(m.get('schema') == 'client_vulkan_call_inputs_v1' and m.get('profile') == PROFILE, 'Explicit client Vulkan input manifest/profile required')
    keys = ('client_lock', 'source_subset', 'shader_model')
    inputs = [artifact(p), artifact(__file__), artifact(IR.__file__), artifact(SH.__file__)] + [m[k] for k in keys]
    lock, subset, shader = [_read(m[k]) for k in keys]
    require(subset.get('schema') == 'client_vulkan_original_subset_v1' and subset.get('profile') == PROFILE, 'Retained original source subset/profile required')
    ns = subset['namespace']
    _namespace(ns)
    require(lock['side'] == 'client' and lock['fingerprint'] == ns['input_fingerprint'], 'Client lock/subset namespace differs')
    files = {r['id']: r for r in lock['files']}
    jar = files['client-game']
    require(jar['digest']['sha256'] == CLIENT_JAR and jar['digest']['size'] == 26836906, 'Original client JAR identity differs')
    rows = subset['class_rows']
    require(class_subset_digest(rows) == CLASS_SUBSET, 'Retained original Class identity subset differs')
    inputs.append(jar)
    archives = {}
    raw_classes = {}
    try:
        for row in rows:
            origin = row['origin']
            ref = files[origin['source_id']]
            if origin['source_id'] not in archives:
                archives[origin['source_id']] = zipfile.ZipFile(checked(ref))
                inputs.append(ref)
            raw_classes[row['name']] = archives[origin['source_id']].read(origin['jar_entry'])
        with zipfile.ZipFile(checked(jar)) as z:
            shader_classes = {role: z.read(name+'.class') for role, name in SHADER_CLASSES.items()}
            shader_inputs = dict(model=shader, classes=shader_classes,
                                 program=z.read('assets/minecraft/shaders/core/blit_screen.json'),
                                 vertex=z.read('assets/minecraft/shaders/core/blit_screen.vsh'),
                                 fragment=z.read('assets/minecraft/shaders/core/blit_screen.fsh'))
    finally:
        for z in archives.values():
            z.close()
    kwargs = dict(profile=m['profile'], policy=m.get('policy'), transform_chain=m.get('transform_chain', []),
                  resource_epoch=m.get('resource_epoch', 'original-pack'))
    inputs = list({r['path']: r for r in inputs}.values())
    for ref in inputs:
        checked(ref)
    return (ns, rows, raw_classes, subset['methods'], subset['finite_chain'], shader_inputs), kwargs, inputs


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--input', type=Path, required=True)
    p.add_argument('--output', type=Path, required=True)
    a = p.parse_args(argv)
    output = a.output.resolve()
    require(any(output.is_relative_to(ROOT/n) for n in ('.boom', 'target', 'dist')) and not output.exists(), 'Fresh ignored project output required')
    args, kwargs, inputs = load_inputs(a.input)
    model = project(*args, **kwargs)
    for ref in inputs:
        checked(ref)
    output.mkdir(parents=True)
    def save(name, value):
        file = output/name
        with file.open('x', encoding='utf-8', newline='\n') as f:
            f.write(json.dumps(value, indent=2)+'\n')
        return artifact(file)
    result = save('model.json', model)
    for ref in inputs:
        checked(ref)
    verification = save('verification.json', dict(verified=True, source_only=True, model=result, inputs=inputs,
                        inputs_before_after_equal=True, runtime_admitted=False, generated_ASM=False,
                        ML_LINK_Native_GPU_Guest_or_Git=False))
    print(json.dumps(dict(model=result, verification=verification, source_verified=True, runtime_admitted=False,
                         blocked_requirements=len(model['blocked_requirements']))))


if __name__ == '__main__':
    main()
