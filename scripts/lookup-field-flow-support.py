"""Emit ClassData support for verified field-backed and special entries."""
from pathlib import Path
import importlib.util


def load(name):
    spec = importlib.util.spec_from_file_location('getter_support_' + name, Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


FLOW = load('lookup-field-flow-source')
SUPPORT = load('derived-lambdaform-ordinary-field-support-source')
SPECIAL = load('derived-lambdaform-special-support-source')
BOUND = load('derived-lambdaform-bound-typed-support-source')
REFERENCE = load('derived-lambdaform-reference-typed-support-source')
LONG = load('derived-lambdaform-reference-long-support-source')
SUPPORT_BY_FAMILY = {'field': SUPPORT, 'special': SPECIAL, 'bound_double': BOUND, 'bound_long': BOUND,
                     'reference_double': REFERENCE, 'typed': REFERENCE, 'long': LONG}
TOOLS = FLOW.ROUTE.GROUPS.K.CAP.B
require = FLOW.require


def definition(io, preflight, target, capture, *, family='field'):
    """Replay either a read-only observation or a separately linked diagnostic."""
    if 'direct_observations' in preflight:
        return FLOW.DIRECT.definition(io, preflight, target, capture, family)
    request = io.read(capture)
    observed = request['parent_build']
    proof = preflight['proof']
    require(preflight['verified'] and preflight['family'] == family and family in SUPPORT_BY_FAMILY and proof['verified']
            and preflight['selected_target'] == target and preflight['observed_build'] == observed != target
            and proof['parent_build'] == observed and proof['capture'] == capture
            and proof['class_file'] == request['classfile'] and not preflight['clean_class_bytes_claimed'],
            'Different parent, source observation or definition')
    evidence = io.read(request['actual_observation_proof'])
    build = io.read(observed)
    require(evidence['actual_build'] == observed and evidence['target_build'] == target
            and evidence['verified'] and build['clean_actual'] == target and build['diagnostic_kernel_after_error_only']
            and build['clean_PE'] == preflight['selected_PE'], 'Unrelated observation image')
    execution = io.read(evidence['execution'])
    require(execution['verified'] and execution['actual_build'] == observed
            and execution['actual_PE'] == evidence['actual_PE'] and execution['EXE'] == build['EXE']
            and execution['Native_executed'] and execution['natural_termination'] and not execution['timed_out']
            and execution['reports'].count(evidence['report']) == 1,
            'Class bytes must be reported by the original diagnostic process')
    raw, blob = FLOW.ROUTE.GROUPS.K.REQUEST.decode(io.checked(evidence['report']).read_bytes())
    require(blob == io.checked(request['classfile']).read_bytes()
            and all(request[k] == value for k, value in raw.items()),
            'Class file or definition arguments changed after observation')
    return observed


def adapter(io, preflight_ref, *, family='field'):
    """Use a private reader for this compilation, preserving the clean parent for native providers."""
    preflight = io.read(preflight_ref)
    require(family in SUPPORT_BY_FAMILY and family == preflight['family'], 'Wrong adapter family')
    support = SUPPORT_BY_FAMILY[family]
    for pin in preflight['inputs']:
        io.checked(pin)

    def qualify(sources, target, capture):
        observed = definition(io, preflight, target, capture, family=family)
        proof = support.F.qualify(sources, observed, capture)
        require(proof == preflight['proof'], 'Original definition changed')
        if family == 'field':
            FLOW.getter(proof['entry_shape'])
        elif family == 'special':
            require(support.F.wide_proof(proof), 'Expected a long or double argument or result')
        else:
            FLOW.check_typed_definition(family, proof)
        return proof

    reader = TOOLS.shadow(support.F, qualify=qualify)
    if family in FLOW.TYPED_RESERVATIONS:
        validate = TOOLS.clone(support._validate, F=reader)
    else:
        validate = TOOLS.clone(support.validate, F=reader)
    initialize = TOOLS.clone(support._assembly, F=reader, validate=validate)
    render = TOOLS.clone(support.assembly, _assembly=initialize, F=reader)
    return TOOLS.shadow(support, F=reader, validate=validate, assembly=render)
