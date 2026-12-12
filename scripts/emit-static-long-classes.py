"""Emit source-qualified static long and reference Classes through the self-authored backend."""
import ctypes as CT
import importlib.util
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[1]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


F = load('static_long_emit_source', ROOT/'scripts/derived-lambdaform-static-long-source.py')
K = load('static_long_emit_keys', ROOT/'scripts/method-handle-link-static-long-source.py')
SIG = load('static_long_emit_sigpoly', ROOT/'scripts/method-handle-sigpoly-call-source.py')
J = load('static_long_emit_types', ROOT/'scripts/derived-lambdaform-reference-long-support-source.py')
G = load('static_long_emit_compiler', ROOT/'scripts/generated-code-revalidation-source.py')
T = load('static_long_emit_native_basic_fixture', ROOT/'tests/method_handle_basic_signature_native.py')
require = F.require


def emit(io, context, preparation, output):
    prep = io.read(preparation)
    if prep['kind'] == 'current_actual_static_reference_intake':
        family = load('static_reference_emit_source', ROOT/'scripts/derived-lambdaform-static-reference-source.py')
        keys = load('static_reference_emit_keys', ROOT/'scripts/method-handle-link-static-key-source.py')
        return _emit(io, context, preparation, output, prep, family, keys, 'Object')
    require(prep['kind'] == 'current_actual_static_long_intake', 'Unknown static compilation family')
    return _emit(io, context, preparation, output, prep, F, K, 'J')


def _emit(io, context, preparation, output, prep, F, K, result_kind):
    ns, template, proof, originals = [io.read(prep[key]) for key in
                                      ('namespace', 'template', 'definition_source', 'original_bindings')]
    require(prep['verified'] and prep['actual_parent'] == context['actual_parent_ref'] and
            ns['old_namespace'] == context['namespace_ref'] and ns['definition_profile'] == F.PROFILE,
            'Complete current static preparation for the selected return type required')
    paths = [ROOT/'Cargo.toml', ROOT/'Cargo.lock'] + sorted((ROOT/'src').rglob('*.rs'))
    paths += sorted((ROOT/'native').rglob('*.inc')) + sorted((ROOT/'native').rglob('*.asm'))
    compiler = io.read(prep['compiler_receipt'])
    gate = G.require_current_compiler(compiler, [io.artifact(path) for path in paths], io.artifact)
    require(compiler['tool'] == prep['compiler'], 'Exact current analyzed/emitting compiler required')
    output = Path(output).resolve()
    require(output.is_relative_to(ROOT/'.boom') and not output.exists(), 'Fresh isolated emission directory required')
    output.mkdir(parents=True)
    owner = context['units']['mhn-intrinsic-basic-signature-pool']
    text = io.checked(owner['assembly']).read_text('utf8')
    canonical = J.check_current_types(text, ns['old_type_capacity'])
    tail = text.split('boom_mhn_basic_signature_type_sorts LABEL BYTE\n')[1].removesuffix('END\n')
    previous_sorts = bytes(int(value) for line in tail.splitlines()
                           for value in line.strip()[5:].split(','))
    require(len(previous_sorts) == ns['old_type_capacity'] and
            ns['type_capacity'] == ns['old_type_capacity'] + len(ns['slots']),
            'Exact actual sort table plus the complete new Class tail required')
    sorts = previous_sorts + bytes([1])*len(ns['slots'])
    sort_ref = io.save(output/'type-sorts.bin', sorts)
    model = dict(canonical, type_capacity=ns['type_capacity'], type_sort_table=sort_ref)
    native_ref = io.artifact(ROOT/'.boom/mhn-intrinsic-abi-v563-a/machine-a/verification.json')
    native = io.read(native_ref)
    require(native['verified'] and context['objects'].count(native['unit']['object']) == 1,
            'Canonicalizer must use the unique actual selected ASM implementation')
    io.checked(native['unit']['object'])
    io.checked(native['unit']['assembly'])
    dll = CT.WinDLL(str(io.checked(native['actual_image'])))
    function = dll.boom_mhn_basic_signature
    function.argtypes, function.restype = [CT.c_void_p]*3 + [CT.c_uint64], CT.c_uint32
    fixture = T.Fixture(function, model, sorts)

    def canonicalize(kind, parameters, result):
        fixture.prepare(kind, parameters, result)
        value = fixture.call()
        return CT.string_at(fixture.output_pointer, value['bytes'])

    domain = io.save(output/'domain.json', dict(template_key=template['key'],
        loader='bootstrap', module='java.base', definition_flags=10, profile=F.PROFILE,
        lookup_host_sha256=template['provenance']['lookup_host']['digest']['sha256'],
        original_dependencies=prep['original_bindings'], runtime_authorization_remains_independent=True))
    original_types = [dict(runtime_type_id=int(cid), class_file=row['class_file'])
                      for cid, row in originals['types'].items()]
    slots, commands, whole = [], [], []
    inputs = [preparation, prep['compiler_receipt'], prep['compiler'], prep['namespace'],
              prep['template'], prep['definition_source'], prep['original_bindings'],
              native_ref, native['actual_image'], owner['assembly'], sort_ref, domain]
    inputs += [io.artifact(module.__file__) for module in (F, K, SIG, J, G, T)]
    inputs.append(io.artifact(__file__))
    with F.C.S.base_scope(Path(context['prefix']['base']['batch']),
                          Path(context['prefix']['base']['plan'])):
        sources = F.C.Sources(Path(context['prefix']['base']['batch']),
                              Path(context['prefix']['base']['plan']))
        require(F.qualify(sources, context['actual_parent_ref'], prep['capture']) == proof,
                'Complete original static qualification must replay')
        handle = sources.lookup('bootstrap', 'java/lang/invoke/MethodHandle')
        raw_handle = F.C.S.original_class(context['summary'], handle)
        type_ids = {F.OBJECT: model['canonical_type_ids']['Object'],
                    'Ljava/lang/invoke/MemberName;': model['canonical_type_ids']['MemberName']}
        type_ids.update({name: model['canonical_type_ids'][name] for name in 'IJFDV'})
        for ordinal, reserved in enumerate(ns['slots']):
            typ = reserved['type_id']
            position = ns['all_slots'].index(reserved)
            definition = dict(key=f'definition:bootstrap:0:{position+1}:{template["name"]}',
                template=template['key'], loader='bootstrap', loader_generation=0, nonce=position+1,
                logical_class_id=context['summary']['classes']+position, runtime_type_id=typ,
                methods=[row['id'] for row in reserved['methods']],
                fields=[reserved['static_field']['id']], symbols=[], class_data_present=True)
            reservation = io.save(output/f'reservation-{ordinal}.json',
                dict(definition=definition, namespace=prep['namespace'],
                     scope=('Independent original static long definition after complete mixed ledger'
                            if result_kind == 'J' else 'Independent original static reference definition')))
            caller = dict(id=typ, name=template['name'], access=0x30, method_ids=definition['methods'],
                origin=dict(loader='bootstrap', source_id='captured-runtime',
                            sha256=ns['class_file']['digest']['sha256']))
            selected = {str(row['id']): dict(class_id=typ, name=row['name'], descriptor=row['descriptor'],
                source_sha256=caller['origin']['sha256'], code_sha256=row['code_sha256'])
                for row in reserved['methods']}
            key = K.project_site(caller, io.checked(ns['class_file']).read_bytes(), handle,
                raw_handle, proof['static_constant'], 184, selected, model, sorts,
                sigpoly_api=SIG, ir_api=F.C.I, frame_api=F.F, split_descriptor=F.C.P.signature,
                resolve_type=lambda loader, descriptor: type_ids[descriptor], canonicalize=canonicalize)
            key['label'] = f'boom_derived_static_key_{typ}_{proof["static_constant"]}'
            K.validate_model(key)
            require(key['full_return_type_ID'] == model['canonical_type_ids'][result_kind] and
                    key['descriptor'] == proof['entry_shape']['target_descriptor'],
                    'Complete key must preserve the exact original result and call descriptor')
            key_ref = io.save(output/f'key-{ordinal}.json', key)
            site_proof = io.save(output/f'site-{ordinal}.json', dict(declaration_uid=46748,
                invocation_descriptor=key['descriptor'], source_opcode=184, source_signature_kind=2,
                entry_point=K.HANDLER, label=key['label'], full_source_key=key_ref,
                production_ASM_canonicalizer=native_ref))
            bindings = [dict(kind='ClassLiteral', constant=proof['self_class_constant'],
                represented_type=typ, class_type=4484, label=f'boom_derived_class_literal{typ}'),
                dict(kind='OwnStaticField', constant=proof['static_field_constant'], declared_slot=0,
                     field_id=reserved['static_field']['id']),
                dict(kind='StaticKeySignaturePolymorphic', constant=proof['static_constant'],
                     **{name: proof['static_declaration'][name] for name in
                        ('holder', 'declared_slot', 'declaration_uid')},
                     label=key['label'], source_proof=site_proof)]
            for name, constant in (('classdata_member', 'classdata_constant'), ('internal_member', 'internal_constant')):
                member = proof[name]
                bindings.append(dict(kind='NormalStatic', constant=proof[constant],
                    holder=member['class_id'], declared_slot=member['declared_slot'],
                    method_uid=member['method'], code_sha256=member['code_sha256'],
                    source_proof=originals['helpers'][name]))
            plan = io.save(output/f'link-plan-{ordinal}.json', dict(schema=1,
                template_key=template['key'], definition_key=definition['key'], object_type=4591,
                original_types=original_types, retained_arrays=[], bindings=bindings, domain_contract=domain))
            emissions = []
            for variant in ('actual', 'canonical'):
                target = output/f'emission-{ordinal}-{variant}.json'
                argv = [prep['compiler']['path'], 'emit', prep['template']['path'],
                        reservation['path'], plan['path'], str(target)]
                with (output/f'emit-{ordinal}-{variant}.log').open('xb') as log:
                    result = subprocess.run(argv, cwd=ROOT, stdout=log, stderr=subprocess.STDOUT,
                                            timeout=45, creationflags=subprocess.CREATE_NO_WINDOW)
                require(result.returncode == 0, f'Own original Code emission failed: {ordinal}, {variant}')
                commands.append(dict(argv=argv, exit_code=0, CreateNoWindow=True))
                emissions.append(io.read(io.artifact(target)))
            require(emissions[0] == emissions[1], 'Whole independently emitted original/canonical JSON must match')
            current, methods = emissions[0], []
            for method in current['methods']:
                original = template['methods'][method['ordinal']]
                require(method['original_code_sha256'] == original['code_sha256'] and
                        method['original_pcs'] == [op['pc'] for op in original['body']['instructions']],
                        'Complete original Code and PC sequence must be retained')
                methods.append(dict(method_uid=method['method_uid'], ordinal=method['ordinal'],
                    name=method['name'], descriptor=method['descriptor'], access=method['access'],
                    code_sha256=original['code_sha256'], code_length=original['body']['code_length'],
                    original_PC_sequence=method['original_pcs'], reference_maps=method['reference_maps'],
                    clinit_uses_body_entry=method['clinit_uses_body_entry']))
            site = dict(constant=proof['static_constant'], label=key['label'],
                invocation_descriptor=key['descriptor'], signature_kind=2, source_opcode=184,
                raw_parameter_type_ids=key['full_parameter_type_IDs'],
                user_parameter_type_ids=key['user_parameter_type_IDs'],
                user_argument_count=key['user_argument_count'], raw_argument_count=key['raw_argument_count'],
                return_type_id=key['full_return_type_ID'], caller_type_id=typ,
                original_declaration_uid=46748, entry_point=K.HANDLER, key_symbol=key['key_symbol'],
                key_model=key, occurrences=[dict(method_ordinal=0, PC=proof['entry_shape']['static_PC'], opcode=184)])
            assembly = io.save(output/f'definition-{ordinal}.asm', current['assembly'])
            whole.append(current['assembly'])
            slots.append(dict(slot=position, local_slot=ordinal, definition=definition,
                reservation=reservation, link_plan=plan, assembly=assembly, methods=methods,
                emission=io.artifact(output/f'emission-{ordinal}-actual.json'),
                canonical_emission=io.artifact(output/f'emission-{ordinal}-canonical.json'),
                bindings=bindings, retained_arrays=[], ordinary_static_calls=[], call_sites=[site],
                static_symbol=f'boom_s{typ}_0', class_literal_symbol=f'boom_derived_class_literal{typ}',
                initializer_body=f'boom_m{reserved["methods"][1]["id"]}_body'))
            print('Emitted original static '+result_kind+' Class '+str(typ), flush=True)
    view = io.read(prep['metadata_view'])
    carrier = io.save(output/'slots.json', dict(schema=2, profile=F.PROFILE,
        actual_parent=context['actual_parent_ref'], raw_Classfile=ns['class_file'],
        namespace=prep['namespace'], template=prep['template'], source_epoch=model['source_epoch'],
        definition_flags=10, initialize=1, lookup_type_id=4925, class_data_type_id=4925,
        current_BSPC_owner=view['current_BSPC_owner'], slots=slots, native_runtime_admission_complete=False))
    assembly = io.save(output/'definitions.asm', '\n'.join(whole))
    for ref in inputs:
        io.checked(ref)
    return io.save(output/'verification.json', dict(verified=True,
        actual_parent=context['actual_parent_ref'], namespace=prep['namespace'],
        compiler=prep['compiler'], compiler_gate=gate, source_preparation=preparation,
        slots=carrier, assembly=assembly, all_actual_canonical_emission_JSON_equal=True,
        original_Code_CP_PC_sequences_preserved=True, production_ASM_canonicalizer=native_ref,
        canonicalizer_calls=fixture.calls, new_ordinary_Code0_bodies=False,
        compiler_commands=commands, inputs=inputs, inputs_before_after_equal=True,
        ML_LINK_Native=False, full_game_ready=False))
