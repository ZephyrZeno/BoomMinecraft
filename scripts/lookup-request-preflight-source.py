"""Choose a source verifier from original JVM declarations and invokeBasic sites.

Choosing a family never admits a definition. The selected verifier must replay
the entire captured Classfile against its actual observation image.
"""
from pathlib import Path
import importlib.util


def load(name):
    spec = importlib.util.spec_from_file_location('request_flow_'+name, Path(__file__).with_name(name+'.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


BATCH = load('generated-long-hidden-batch-source')
SPREAD = load('derived-lambdaform-spread-source')
TYPED = load('derived-lambdaform-reference-typed-source')
FIELD = load('derived-lambdaform-ordinary-field-source')
SPECIAL = load('derived-lambdaform-special-source')
BOUND = load('derived-lambdaform-bound-typed-source')
GROUPS = load('lookup-class-request-groups')
F, require = BATCH.F, BATCH.require
FAMILIES = dict(long=F, spread=SPREAD, typed=TYPED, field=FIELD, special=SPECIAL, bound_double=BOUND, bound_long=BOUND,
                reference_double=TYPED)


def proof_schema(family, shape=None):
    reader = FAMILIES[family]
    if family == 'bound_long':
        require(shape is None or reader.long_shape(shape), 'Expected a bound long argument or result')
        return reader.LONG_SCHEMA if shape is None else reader.schema_for(shape)
    if family not in ('bound_double', 'reference_double'):
        return reader.SCHEMA
    if shape is None:
        return reader.DOUBLE_SCHEMA
    require(reader.double_shape(shape), 'Expected typed double arguments or result')
    return reader.schema_for(shape)


def family_for_raw(raw):
    require(raw.methods, 'Expected a concrete original method')
    body = raw.code(raw.methods[0])
    require(body is not None, 'Missing original method body')
    if getattr(raw, 'name', None) == BOUND.BOUND:
        shape = BOUND.entry_shape(raw)
        if BOUND.long_shape(shape):
            return 'bound_long'
        require(BOUND.double_shape(shape), 'Expected a bound double argument or result')
        return 'bound_double'
    if raw.methods[0]['name'] == 'invokeSpecial':
        require(raw.name == 'java/lang/invoke/LambdaForm$DMH', 'Expected an original DMH entry')
        SPECIAL.entry_shape(raw)
        return 'special'
    if TYPED.uses_double(raw.methods[0]['descriptor']):
        TYPED.entry_shape(raw)
        return 'reference_double'
    # A getReference from a static base carries a long offset but has no
    # invokeBasic or spread arguments. Check the whole reference/long flow.
    virtuals = []
    for op in F.C.I.stream(body['bytes']):
        if op['opcode'] != 182:
            continue
        index = op['operand']['Constant']
        require(0 < index < len(raw.cp) and raw.cp[index] and raw.cp[index][0] == 10,
                'Expected a method reference for invokevirtual')
        member = raw.member(index)
        virtuals.append(member)
        if (member['owner'], member['name'], member['descriptor']) == (
                'jdk/internal/misc/Unsafe', 'getReference', '(Ljava/lang/Object;J)Ljava/lang/Object;'):
            FIELD.entry_shape(raw)
            return 'field'
    family = BATCH.family_for_raw(raw)
    if family != 'typed':
        return family
    for member in virtuals:
        if member['owner'] == 'java/lang/invoke/MethodHandle' and member['name'] == 'invokeBasic':
            args, result = F.C.P.signature(member['descriptor'])
            if result == 'J' or 'J' in args:
                return 'long'
    return family


def qualify(io, sources, group, target, clean_pe):
    """Check one independent request for every byte-identical observation group."""
    require(group['captures'] and not group['matching_template_indices'], 'Expected a new observed definition')
    replay = GROUPS.collect(io, target, clean_pe, group['captures'])
    require(len(replay['groups']) == 1 and group['observed_build'] == replay['observed_build']
            and group['observed_PE'] == replay['observed_PE'] and group['actual_build'] == target
            and group['actual_PE'] == clean_pe
            and all(group[k] == v for k, v in replay['groups'][0].items()),
            'The declared group must reproduce all observations')
    cls = group['original_classes'][0]
    raw = F.C.I.Source(io.checked(cls).read_bytes())
    family = family_for_raw(raw)
    expected = {'special': 'java/lang/invoke/LambdaForm$DMH',
                'bound_double': BOUND.BOUND, 'bound_long': BOUND.BOUND}.get(family, 'java/lang/invoke/LambdaForm$MH')
    require(raw.name == group['original_name'] == expected, 'Unexpected original LambdaForm family')
    reader = FAMILIES[family]
    proof = reader.qualify(sources, replay['observed_build'], group['captures'][0])
    require(proof['verified'] and proof['parent_build'] == replay['observed_build'] != target
            and proof['class_file'] == cls and proof['schema'] == proof_schema(family, proof.get('entry_shape')),
            'Original source verification failed')
    inputs = [*replay['inputs'], *proof['inputs'], io.artifact(__file__), io.artifact(BATCH.__file__),
              io.artifact(reader.__file__)]
    for ref in inputs:
        F.A.checked(ref)
    return dict(verified=True, family=family, proof=proof, selected_target=target, inputs=inputs,
                observed_build=replay['observed_build'], observation_count=len(group['captures']),
                clean_class_bytes_claimed=False, compiled=False, linked=False, full_game_ready=False)
