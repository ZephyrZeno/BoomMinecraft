"""Generate per-template support with exact keys for the combined type table."""
import ctypes as CT
import hashlib
import importlib.util
from pathlib import Path


def load(name):
    spec = importlib.util.spec_from_file_location('lookup_support_'+name, Path(__file__).with_name(name+'.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


E = load('emit-lookup-hidden-batch')
STATIC = load('derived-lambdaform-static-reference-support-source')
REBASE = load('derived-signature-rebase-source')
require = E.require


def _tables(io, context, groups, output):
    unit = context['units']['mhn-intrinsic-basic-signature-pool']
    require(context['objects'].count(unit['object']) == 1, 'Exact selected signature table required')
    source = io.checked(unit['assembly']).read_text('utf8')
    base = context['namespace']['type_capacity']
    canonical = STATIC.J.check_current_types(source, base)
    tail = source.split('boom_mhn_basic_signature_type_sorts LABEL BYTE\n')[1].removesuffix('END\n')
    actual = bytes(int(x) for line in tail.splitlines() for x in line.strip()[5:].split(','))
    require(len(actual) == base, 'Exact complete current sort table required')
    tables = []
    for index, group in enumerate(groups):
        capacity = group['type_capacity']
        require(group['old_type_capacity'] == len(actual)
                and [s['type_id'] for s in group['slots']] == list(range(len(actual), capacity)),
                'Only new reference types may extend the dense sort table')
        actual += bytes([1])*len(group['slots'])
        ref = io.save(output/f'type-sorts-{index}.bin', actual)
        model = dict(canonical, schema='BSPC128_original_type_sorts_v1', maximum_parameter_slots=255,
                     type_capacity=capacity, type_sort_table=ref)
        tables.append((model, actual))
    REBASE.validate_extension(*tables[0], *tables[1])
    return tables


def _canonicalizer(io, context, native_ref, tables):
    expected = E.ROOT/'.boom/mhn-intrinsic-abi-v563-a/machine-a/verification.json'
    require(native_ref == io.artifact(expected), 'Production canonicalizer evidence required')
    native = io.read(native_ref)
    require(native['verified'] and context['objects'].count(native['unit']['object']) == 1,
            'Canonicalizer must belong to the selected graph')
    inputs = [native_ref, native['unit']['object'], native['unit']['assembly'], native['actual_image']]
    for ref in inputs:
        io.checked(ref)
    dll = CT.WinDLL(str(io.checked(native['actual_image'])))
    function = dll.boom_mhn_basic_signature
    function.argtypes, function.restype = [CT.c_void_p]*3 + [CT.c_uint64], CT.c_uint32
    fixtures = {model['type_capacity']: E.STATIC.T.Fixture(function, model, sorts) for model, sorts in tables}

    def canonicalize(model, sorts, kind, arguments, result):
        require((model, sorts) in tables, 'Bound signature table required')
        fixture = fixtures[model['type_capacity']]
        fixture.prepare(kind, arguments, result)
        value = fixture.call()
        return CT.string_at(fixture.output_pointer, value['bytes'])

    return canonicalize, inputs


def _rebind(source, carrier, tables, canonicalize):
    keys = {}
    old, final = tables[0][0], tables[1][0]
    for slot in carrier['slots']:
        site, = slot['call_sites']
        key = site['key_model']
        label = site['key_symbol']
        require(label not in keys and key['key_symbol'] == key['signature_symbol'] == label
                and key['caller']['id'] == site['caller_type_id'] == slot['definition']['runtime_type_id']
                and key['full_return_type_ID'] == site['return_type_id'] == old['canonical_type_ids']['Object']
                and key['full_parameter_type_IDs'] == site['raw_parameter_type_ids']
                and key['type_capacity'] == old['type_capacity'], 'Unique original static call and result required')
        keys[label] = STATIC.K.validate_model(key)
    target, proof = REBASE.project(source, keys, *tables[0], *tables[1], canonicalize=canonicalize)
    blocks = REBASE._blocks(target)
    models = {}
    for slot in carrier['slots']:
        site, = slot['call_sites']
        label = site['key_symbol']
        packet = blocks[label][0]
        model = dict(site['key_model'], type_capacity=final['type_capacity'],
                     canonical_BSGN_hex=packet.hex(), canonical_BSGN_SHA256=hashlib.sha256(packet).hexdigest())
        require(STATIC.K.validate_model(model) == packet, 'Complete final static signature required')
        models[label] = model
    return target, proof, models


def generate(io, context, emitted_ref, output):
    output = Path(output).resolve()
    require(output.is_relative_to(E.ROOT/'.boom') and not output.exists(), 'Fresh isolated output required')
    emitted = io.read(emitted_ref)
    batch = io.read(emitted['batch'])
    require(emitted['verified'] and emitted['actual_parent'] == context['actual_parent_ref']
            and emitted['namespace'] == batch['namespace'], 'Complete batch emission required')
    inputs = [emitted_ref, *emitted['inputs'], context['units']['mhn-intrinsic-basic-signature-pool']['assembly']]
    inputs.extend(io.artifact(module.__file__) for module in (E, STATIC, REBASE, STATIC.K, E.S, E.STATIC.T))
    inputs.append(io.artifact(__file__))
    for ref in inputs:
        io.checked(ref)
    paths = context['prefix']['base']
    rows = []
    with STATIC.F.C.S.base_scope(Path(paths['batch']), Path(paths['plan'])):
        sources = STATIC.F.C.Sources(Path(paths['batch']), Path(paths['plan']))
        groups = E.replay(io, context, sources, batch)
        output.mkdir(parents=True)
        tables = _tables(io, context, groups, output)
        inputs.extend(model['type_sort_table'] for model, _ in tables)
        for index, (family, api) in enumerate((('static', STATIC), ('spread', E.S))):
            emission = io.read(emitted[family])
            carrier = io.read(emission['slots'])
            group, model = groups[index], tables[index][0]
            require(emission['verified'] and emission['namespace'] == carrier['namespace'] == batch['groups'][index]['namespace']
                    and carrier['actual_parent'] == context['actual_parent_ref'], 'Exact source and caller identities required')
            root, = group['new_failure_root_spans']
            support = api.assembly(sources, group, carrier, group['definition_source'],
                                   model['source_epoch'], model['namespace_token'], root['symbol'])
            text = support.pop('assembly').encode('ascii')
            if index == 0:
                support['local_assembly'] = io.save(output/'static-before.asm', text)
                canonicalize, native = _canonicalizer(io, context, emission['production_ASM_canonicalizer'], tables)
                inputs.extend([*native, support['local_assembly']])
                text, inverse, keys = _rebind(text, carrier, tables, canonicalize)
                support.update(capacity_rebase=inverse, final_key_models=keys)
            asm = io.save(output/(family+'.asm'), text)
            rows.append(dict(namespace=emission['namespace'], assembly=asm, root=root,
                             carrier=emission['slots'], template_index=group['templates'][-1]['index'], support=support))
            inputs.append(asm)
    for ref in inputs:
        io.checked(ref)
    return io.save(output/'verification.json', dict(verified=True, actual_parent=context['actual_parent_ref'],
        namespace=batch['namespace'], groups=rows, final_table=tables[1][0], inputs=inputs, emission=emitted_ref,
        existing_image_keys_rebound=False, linked=False, executed=False, full_game_ready=False))
