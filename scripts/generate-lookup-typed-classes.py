"""Build original typed MH definitions from a qualified server observation.

All preparation stays under the caller's fresh build directory. The output is
an assembly candidate. It does not publish a class or start a second runtime.
"""
from pathlib import Path
import importlib.util
import subprocess


ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location('typed_emitter', Path(__file__).with_name('emit-lookup-typed-classes.py'))
EMIT = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(EMIT)
FLOW = EMIT.SUPPORT.FLOW
KERNEL = EMIT.load('lookup-retained-kernel-source')
TYPES = EMIT.load('method-handle-basic-signature-source')
require = FLOW.require


def _owners(context):
    """Inventory the physical objects behind logical keys such as guarded entries."""
    units = context['units']
    physical = {unit['role']: unit for unit in units.values()}
    require(len(physical) == len(units), 'Multiple logical owners claim the same installed role')
    return FLOW.BASE.owner_inventory(dict(context, units=physical))


def _classdata(member, selection, *, expected_uid=47111):
    uid = member['method']
    expected = dict(class_id=member['class_id'], name=member['name'], descriptor=member['descriptor'],
                    code_sha256=member['code_sha256'], source_sha256=member['class_sha256'])
    names = [f'boom_m{uid}', f'boom_m{uid}_body']
    functions = selection['selected_function_sha256']
    require(uid == expected_uid and selection['selected_methods'].get(str(uid)) == expected
            and all(n in functions for n in names), 'Original helper entry and body required')
    return dict(method_uid=uid, code_sha256=member['code_sha256'], normal_entry_provided=True,
                normal_body_provided=True, original_member=member,
                compiled_original_functions={name: functions[name] for name in names})


def _originals(io, context, sources, reader, proof, definition, output):
    special = reader is FLOW.ROUTE.SPECIAL
    owner = proof['internal_member']['class_id'] if special else proof['original_field_holder']['id']
    pending = [4591, 4484, 4680, 4925, 4941, 4939, owner, proof['classdata_member']['class_id']]
    types = {}
    folder = output / 'originals'
    folder.mkdir()
    while pending:
        ident = pending.pop()
        if ident in types:
            continue
        cls = sources.classes[ident]
        raw, refs = reader.A.original_class(sources.summary, cls)
        types[ident] = dict(name=cls['name'], class_file=io.save(folder / f'{ident}.class', raw),
                            source_origin=cls['origin'], source_inputs=refs, original_class=cls)
        if cls['superclass']:
            pending.append(sources.lookup(cls['origin']['loader'], cls['superclass'])['id'])
    closure = context['state']['source_closure']
    selection = io.read(closure)
    if special:
        normal = {}
        for key, uid in (('internal_member', 45855), ('classdata_member', 47111)):
            helper = _classdata(proof[key], selection, expected_uid=uid)
            normal[key] = io.save(output / (key + '.json'), dict(
                helper, actual_parent=context['actual_parent_ref'], source_closure=closure))
        return io.save(output / 'bindings.json', dict(verified=True, types=types,
            definition_source=definition, normal_sources=normal))
    method = _classdata(proof['classdata_member'], selection)
    normal = io.save(output / 'classdata.json', dict(method, actual_parent=context['actual_parent_ref'],
                                                    source_closure=closure))
    fields = io.save(output / 'fields.json', dict(verified=True, rows=proof['field_bindings'],
        definition_source=definition, runtime_index=context['summary']['runtime_metadata']['index'],
        original_source_inputs=types[owner]['source_inputs']))
    return io.save(output / 'bindings.json', dict(verified=True, types=types, definition_source=definition,
                                                 field_bindings=fields, classdata_source=normal))


def _pool(io, context, ns, output):
    capacity = io.read(context['components']['Source_components']['capacity'])
    old = io.read(capacity['models']['BSPC'])
    sorts = io.checked(old['type_sort_table']).read_bytes()
    owner = context['units']['mhn-intrinsic-basic-signature-pool']['assembly']
    require(old['type_capacity'] == context['namespace']['type_capacity']
            and TYPES.pool_assembly(old, sorts) == io.checked(owner).read_text('utf8')
            and ns['type_capacity'] == old['type_capacity'] + len(ns['slots']),
            'Signature table must extend the active type map by exactly the reserved class count')
    extended = sorts + bytes([1]) * len(ns['slots'])
    model = dict(old, type_capacity=ns['type_capacity'], type_sort_table=io.save(output / 'type-sorts.bin', extended))
    return io.save(output / 'types.json', model), io.save(output / 'types.asm', TYPES.pool_assembly(model, extended))


def _origin(template, parent, request, capture):
    original, provenance = template['parent'], template['provenance']
    require(provenance['hidden'] and provenance['class_data_present'] and provenance['definition_flags'] == 10
            and provenance['loader'] == 'bootstrap' and provenance['module'] == 'java.base'
            and provenance['lookup_host_name'] == 'java/lang/invoke/LambdaForm'
            and provenance['generator_name'] == 'java/lang/invoke/InvokerBytecodeGenerator'
            and provenance['parent_epoch'] == original['source_epoch']
            and provenance['class_file_sha256'] == template['input']['class_file']['digest']['sha256'],
            'Expected an existing bootstrap LambdaForm template')
    digest = parent['digest']['sha256']
    model = dict(original, namespace='actual:' + digest, source_seal=parent)
    return model, dict(provenance, namespace=model['namespace'], parent_seal_sha256=digest,
                       class_file_sha256=request['classfile']['digest']['sha256'],
                       capture_sha256=capture['digest']['sha256'])


def _analyze(io, context, reader, request, capture, prototype, compiler, output):
    prior = io.read(prototype)
    require(any(t['class_file'] == prior['input']['class_file'] for t in context['namespace']['templates']),
            'Prototype class must be installed in the selected namespace')
    parent, provenance = _origin(prior, context['actual_parent_ref'], request, capture)
    for key in ('lookup_host', 'generator'):
        io.checked(provenance[key])
    folder = output / 'intake'
    folder.mkdir()
    source = io.save(folder / 'provenance.json', provenance)
    inputs = io.save(folder / 'input.json', dict(class_file=request['classfile'], capture=capture, provenance=source))
    parent_ref = io.save(folder / 'parent.json', parent)
    target = folder / 'template.json'
    argv = [str(io.checked(compiler)), 'analyze', inputs['path'], parent_ref['path'], str(target)]
    with (folder / 'analyze.log').open('xb') as log:
        result = subprocess.run(argv, cwd=ROOT, stdout=log, stderr=subprocess.STDOUT,
                                creationflags=subprocess.CREATE_NO_WINDOW, timeout=45)
    require(result.returncode == 0, 'Compiler analysis failed, see intake/analyze.log')
    ref = io.artifact(target)
    template = io.read(ref)
    raw = reader.C.I.Source(io.checked(request['classfile']).read_bytes())
    require(template['input'] == io.read(inputs) and template['parent'] == parent
            and template['name'] == raw.name and len(template['methods']) == len(raw.methods)
            and all(m['descriptor'] == r['descriptor'] and m['name'] == r['name']
                    for m, r in zip(template['methods'], raw.methods, strict=True)),
            'Analyzer must preserve the original class and method declarations')
    return ref, argv, [source, inputs, parent_ref, provenance['lookup_host'], provenance['generator']]


def generate(io, context, sources, qualification, kernel_origin, evidence, prototype, output, *, capacity=8):
    """Use the actual server's kernel, source selection and compiler for a new typed request."""
    output = Path(output).resolve()
    require(output.is_relative_to(ROOT / '.boom') and not output.exists(), 'Fresh isolated output required')
    target, pe = context['actual_parent_ref'], context['current_PE']
    pre = io.read(qualification)
    family = pre['family']
    require(family in EMIT.RESERVE and pre['verified'] and pre['selected_target'] == target
            and pe in pre['inputs'] and pre.get('selected_PE', pe) == pe and pre['observation_count'] > 0,
            'Typed request must belong to this server and executable')
    proof = pre['proof']
    capture = proof['capture']
    request = io.read(capture)
    pre = dict(pre, selected_PE=pe, validated_preflight=qualification)
    EMIT.SUPPORT.definition(io, pre, target, capture, family=family)
    FLOW.BASE.pe_admission(context, io.read(pe))
    owners = _owners(context)
    binding = KERNEL.admit(io, context, kernel_origin, evidence)
    compiler_ref = context['current_compiler']
    files = [ROOT / 'Cargo.toml', ROOT / 'Cargo.lock'] + sorted((ROOT / 'src').rglob('*.rs'))
    files += sorted((ROOT / 'native').rglob('*.inc')) + sorted((ROOT / 'native').rglob('*.asm'))
    gate = FLOW.BASE.G.require_current_compiler(io.read(compiler_ref), [io.artifact(p) for p in files], io.artifact)
    reader = FLOW.ROUTE.FAMILIES[family]
    output.mkdir()
    pf = io.save(output / 'preflight.json', pre)
    definition = io.save(output / 'definition.json', proof)
    metadata = io.save(output / 'owners.json', dict(verified=True, derived_namespace=context['namespace_ref'],
        units=owners, all_effective_objects_in_actual_image=True))
    view = io.save(output / 'metadata.json', dict(verified=True, view_only=True, Source_only=True,
        actual_parent=target, actual_PE=pe, metadata_candidate=metadata, namespace=context['namespace_ref']))
    ns = EMIT.RESERVE[family](io, sources, context, pf, definition, binding, view, capacity=capacity)
    nsref = io.save(output / 'namespace.json', ns)
    originals = _originals(io, context, sources, reader, proof, definition, output)
    model, assembly = _pool(io, context, ns, output)
    template, argv, inputs = _analyze(io, context, reader, request, capture, prototype, gate['tool'], output)
    if 'direct_observations' in pre:
        evidence_refs = pre['direct_observations']
        observation = io.read(io.read(evidence_refs[0])['observation'])['timeline']
        inputs.extend([*evidence_refs, io.artifact(FLOW.DIRECT.__file__)])
    else:
        observation = request['actual_observation']
        inputs.append(request['actual_observation_proof'])
    inputs.extend([qualification, pf, prototype, evidence, context['state_ref'], context['namespace_ref'],
                   target, pe, compiler_ref, capture, request['classfile'], observation,
                   context['state']['source_closure'], metadata, view,
                   definition, nsref, originals, model, assembly, template, io.artifact(__file__),
                   *[io.artifact(m.__file__) for m in (EMIT, FLOW, FLOW.BASE, reader, KERNEL, TYPES)]])
    for ref in inputs:
        io.checked(ref)
    prep = io.save(output / 'preparation.json', dict(verified=True, actual_parent=target, namespace=nsref,
        definition_source=definition, capture=capture, raw_observation=observation,
        metadata_view=view, original_bindings=originals, new_BSPC=model, new_BSPC_assembly=assembly,
        template=template, compiler=gate['tool'], compiler_receipt=compiler_ref, analyze_command=argv,
        analyze_CreateNoWindow=True, analyze_exit_code=0, inputs=inputs, source_only=True,
        actual_authority_unchanged=True, Native_or_JVM_executed=False, full_game_ready=False))
    emission = EMIT.emit(io, context, sources, pf, prep, binding, output / 'emission')
    return dict(preflight=pf, preparation=prep, namespace=nsref, emission=emission)
