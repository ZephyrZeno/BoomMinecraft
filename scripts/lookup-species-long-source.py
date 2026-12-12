"""Qualify a long-returning bootstrap LambdaForm over a named Species_LI.

The original JDK table has no entry for a dynamically defined holder. Resolve
both GETFIELD instructions through the generated class and the field lookup
catalogue installed in the clean executable. Never use a captured object as a
runtime constant.
"""
from pathlib import Path
from types import SimpleNamespace
import importlib.util
import inspect


def load(name):
    spec = importlib.util.spec_from_file_location('species_long_'+name, Path(__file__).with_name(name+'.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


RETAINED = load('lookup-retained-kernel-source')
CATALOGUE = load('lookup-species-field-catalogue')
LONG = load('derived-lambdaform-reference-long-source')
SUPPORT = load('derived-lambdaform-reference-long-support-source')
BASE = load('generated-reference-void-prepare')
B, H, require = RETAINED.CAP.B, LONG.H, LONG.require
OBJECT = LONG.OBJECT
HOLDER = 'java/lang/invoke/BoundMethodHandle$Species_LI'
TYPE_IDS = {OBJECT: 4591, 'I': 109940, 'Ljava/lang/invoke/BoundMethodHandle$SpeciesData;': 4869}
SCHEMA = 'source_bound_MH_named_Species_LI_long_v1'


def field_value(field, receiver, cp):
    require(field['owner'] == receiver['type'] == HOLDER and
            (field['name'], field['descriptor']) in (('argL0', OBJECT), ('argI1', 'I')),
            'Only the original Species_LI final instance fields are admitted')
    expression = dict(field_constant=cp, receiver=receiver['expression'])
    if field['descriptor'] == 'I':
        return dict(kind='int', type='I', expression=expression)
    return dict(kind='reference', type='java/lang/Object', expression=expression)


# Keep the existing JVM slot, TOP, receiver, invokeBasic and return checks.
_read_shape, SHAPE_INVERSE = H.project(LONG.entry_shape, [
    ("""require(field['descriptor'] == OBJECT and receiver['type'] == field['owner'],
                    'Original cast holder and Object instance field required')
            fields.setdefault(cp, field)
            stack.append(reference('java/lang/Object', dict(
                field_constant=cp, receiver=receiver['expression'])))""",
     """stack.append(field_value(field, receiver, cp))
            fields.setdefault(cp, field)""")], dict(field_value=field_value))


def entry_shape(raw):
    shape = _read_shape(raw)
    sites = shape['invoke_sites']
    require(shape['parameter_descriptors'] == [OBJECT, OBJECT] and shape['entry_result_descriptor'] == 'J'
            and len(shape['fields']) == 2 and {r['name'] for r in shape['fields']} == {'argL0', 'argI1'}
            and len(sites) == len(shape['invoke_PCs']) == 1
            and sites[0]['invocation_descriptor'] == '('+OBJECT+'I)J',
            'Expected both Species_LI fields and one Object/int to long invocation')
    constants = {f['name']: cp for f, cp in zip(shape['fields'], shape['field_constants'])}
    base = dict(cast=HOLDER, value=dict(parameter=0))
    handle = dict(field_constant=constants['argL0'], receiver=base)
    integer = dict(field_constant=constants['argI1'], receiver=base)
    call = dict(invoke_constant=sites[0]['constant'],
                receiver=dict(cast='java/lang/invoke/MethodHandle', value=handle),
                arguments=[dict(parameter=1), integer])
    require(shape['result_expression'] == call and shape['ordered_call_expressions'] == [call],
            'Original method argument, handle, bound integer and result must flow to the exact call')
    return shape


def bindings(shape, record, declaration, raw, fields):
    digest = record['class_file']['digest']['sha256']
    require(raw.access & 16 and raw.name == shape['holder'] == HOLDER and
            declaration['parent'] == 4865 and
            CATALOGUE.qualify(record, declaration, raw, digest, TYPE_IDS) == fields,
            'Catalogue differs from the named Classfile, layout or loader')
    table = {(f['name'], f['descriptor']): f for f in fields if f['access'] == 16}
    result = []
    for cp, field in zip(shape['field_constants'], shape['fields'], strict=True):
        key = field['name'], field['descriptor']
        require(field['owner'] == HOLDER and key in table, 'Unresolved or duplicate Species field')
        row = table.pop(key)
        result.append(dict(constant=cp, field_id=row['id'], holder=record['type_id'],
                           declared_slot=row['index'], name=row['name'], descriptor=row['descriptor'],
                           offset=row['offset'], storage_bytes=row['storage_bytes'], reference=row['reference'],
                           access=row['access'], Class_SHA256=digest, generated_catalogue_row=row))
    require(not table and len({r['constant'] for r in result}) == 2, 'Both distinct fields are required')
    return result


def verify_observations(io, target, capture, ref):
    batch = io.read(ref)
    require(batch['verified'] and batch['actual_build'] == target and not batch['matching_template_indices']
            and len(batch['captures']) == len(batch['original_classes']) == 2
            and capture['digest'] in [item['digest'] for item in batch['captures']],
            'Two complete previously unseen requests from this build required')
    inputs = [ref, batch['actual_PE'], batch['observed_PE'], capture]
    pids, digests = set(), set()
    for source, original in zip(batch['captures'], batch['original_classes']):
        observed, pins, inverse = RETAINED.verify_record(io, target, source)
        request = io.read(source)
        receipt = io.read(request['actual_observation_proof'])
        require(observed == batch['observed_build'] and receipt['actual_PE'] == batch['observed_PE']
                and io.read(observed)['clean_PE'] == batch['actual_PE'] and request['classfile'] == original,
                'Observation target or Classfile differs')
        pids.add(io.read(receipt['execution'])['owned_PID'])
        digests.add(original['digest']['sha256'])
        inputs.extend(pins)
    require(len(pids) == 2 and len(digests) == 1, 'Separate native processes must request identical bytes')
    return batch, inputs, inverse


def resolve(io, target, batch, origin):
    build, pe = io.read(target), io.read(batch['actual_PE'])
    namespace = build['namespace']
    catalogue = io.read(build['field_Source'])
    machine = io.read(build['field_machine'])
    loader = io.read(origin['definition_data'])
    model = loader['outputs']['definition_model']
    require(pe['verified'] and pe['actual_build'] == target and pe['EXE'] == build['EXE']
            and pe['complete_named_relocation_closure'] and pe['original_FieldID_and_UFMP_verified']
            and pe['namespace'] == namespace == loader['namespace'] == catalogue['namespace']
            and loader['verified'] and catalogue['verified'] and catalogue['actual_parent'] == build['parent']
            and machine['verified'] and machine['Source'] == build['field_Source']
            and build['field_machine'] in build['inputs'] and machine['units'] == build['changed_units'],
            'The named field catalogue must belong to the selected clean executable')
    units = {u['role']: u for u in machine['units']}
    require(set(units) == {'source-field-lookup-index', 'mhn-field-resolver'} and
            len(machine['units']) == len(catalogue['units']) == 2 and all(
                io.checked(u['assembly']).read_bytes() == io.checked(units[u['role']]['assembly']).read_bytes() and units[u['role']]['complete_COFF_equal']
                and build['objects'].count(units[u['role']]['object']) == 1 for u in catalogue['units']),
            'Both paired field services must be installed')
    cid = catalogue['declaring_type']
    record, = [r for r in io.read(namespace)['all_named_additions'] if r['type_id'] == cid]
    declaration, = [r for r in io.read(model)['rows'] if r['class_id'] == cid]
    classfile = record['class_file']
    raw = LONG.C.I.Source(io.checked(classfile).read_bytes())
    refs = [namespace, origin['definition_data'], model, build['field_Source'], build['field_machine'],
            classfile, *[u['assembly'] for u in catalogue['units']], *[u[k] for u in units.values() for k in ('assembly', 'object')]]
    holder = dict(id=cid, name=raw.name, superclass=raw.parent, class_file=classfile, source_inputs=refs,
                  origin=dict(loader='bootstrap', generated=True, sha256=classfile['digest']['sha256']))
    return holder, (record, declaration, raw, catalogue['fields'])


def qualify(sources, target, capture, origin):
    io = SimpleNamespace(read=LONG.N.read, checked=LONG.N.checked, artifact=LONG.A.artifact)
    batch, pins, inverse = verify_observations(io, target, capture, origin['captures'])
    holder, args = resolve(io, target, batch, origin)
    # Only replace the old JDK-only field resolver. The bootstrap ClassData
    # initializer, original invokeBasic declaration and capture checks remain.
    code = inspect.getsource(LONG.R.qualify)
    old = code[code.index("    holder=sources.lookup("):code.index("    mh=sources.lookup(")]
    qualified, resolver_inverse = H.project(LONG.R.qualify, [
        (old, "    holder=named_holder;bindings=bind_fields(shape,*field_sources)\n"),
        ("request['classfile'],index,A.artifact", "request['classfile'],*holder['source_inputs'],A.artifact"),
        ('for cls in(holder,mh,', 'for cls in(mh,')],
        dict(named_holder=holder, field_sources=args, bind_fields=bindings, entry_shape=entry_shape,
             SCHEMA=SCHEMA, __file__=__file__))
    proof = B.clone(LONG.qualify, _qualify=qualified)(sources, batch['observed_build'], capture)
    inputs = proof['inputs'] + pins + [io.artifact(m.__file__) for m in (CATALOGUE, LONG, SUPPORT)]
    for ref in inputs:
        LONG.A.checked(ref)
    return dict(proof, target_build=target, named_holder_origin=origin, inputs=inputs,
                field_resolution_inverse=resolver_inverse, shape_inverse=SHAPE_INVERSE,
                retained_kernel_inverse=inverse, observed_in_distinct_process=True)


def register_holder(originals, pending, holder):
    originals[holder['id']] = dict(name=holder['name'], class_file=holder['class_file'],
                                   source_origin=holder['origin'], source_inputs=holder['source_inputs'])
    pending.append(4865)


def prepare(io, context, output, kernel_origin, evidence, parent_prototype, provenance_prototype, *, capacity=8):
    binding = RETAINED.admit(io, context, kernel_origin, evidence)
    target = context['actual_parent_ref']
    origin = dict(captures=context['current_request_captures'],
                  definition_data=context['components']['Source_components']['definition_data'])
    batch = io.read(origin['captures'])
    capture = batch['captures'][0]
    require(batch['actual_build'] == target and batch['actual_PE'] == context['current_PE'],
            'Current native observation required')

    def replay(sources, parent, request):
        return qualify(sources, parent, request, origin)

    limit = binding['template_limit']
    dimensions, dim_inverse = H.project(BASE.planned_dimensions, [
        ("before['templates']<64", "before['templates']<NATIVE_TEMPLATE_LIMIT")],
        dict(NATIVE_TEMPLATE_LIMIT=limit))
    leaf, reserve_inverse = H.project(LONG.L.reserve, [
        ("len(old['templates'])<64", "len(old['templates'])<NATIVE_TEMPLATE_LIMIT")],
        dict(LONG._reserve.__globals__, NATIVE_TEMPLATE_LIMIT=limit, qualify=replay))
    original_reserve = B.clone(LONG.reserve, _reserve=leaf)

    def reserve(*args, **kwargs):
        result = original_reserve(*args, **kwargs)
        return dict(result, native_capacity_binding=binding, named_holder_origin=origin,
                    native_capacity_reservation_Source_inverse=reserve_inverse)

    core, prep_inverse = H.project(BASE.prepare, [
        ("previous=io.read(context['state']['next_definition_source']);request=io.read(previous['capture'])",
         "request=io.read(verified_capture)"),
        ("request['parent_build']==parent and previous['class_file']==request['classfile']",
         "request['parent_build']==observed_build and parent==target_build"),
        ("   cls=sources.classes[ident];blob,refs=",
         """   if ident==proof['original_field_holder']['id']:
    register_holder(originals,pending,proof['original_field_holder'])
    continue
   cls=sources.classes[ident];blob,refs="""),
        ("kind='current_authority_reference_void_intake'", "kind='named_Species_LI_long_intake'")],
        dict(F=B.shadow(LONG, qualify=replay, reserve=reserve), planned_dimensions=dimensions,
             register_holder=register_holder, verified_capture=capture, observed_build=batch['observed_build'],
             target_build=target))
    ref = core(io, context, output, parent_prototype, provenance_prototype, capacity)
    result = io.read(ref)
    unit = context['units']['mhn-intrinsic-basic-signature-pool']
    canonical = SUPPORT.check_current_types(io.checked(unit['assembly']).read_text('utf8'),
                                            context['namespace']['type_capacity'])
    result.update(current_canonical_types=canonical, current_BSPC_Source=unit['assembly'],
                  current_capture=capture, observed_build=batch['observed_build'], target_build=target,
                  original_preparation=ref, preparation_inverse=prep_inverse,
                  dimension_inverse=dim_inverse, native_capacity_binding=binding)
    result['inputs'] += [ref, capture, unit['assembly'], *binding['inputs'], *origin.values(),
                         io.artifact(__file__), io.artifact(SUPPORT.__file__)]
    for pin in result['inputs']:
        io.checked(pin)
    return io.save(Path(output)/'named-long-intake.json', result)
