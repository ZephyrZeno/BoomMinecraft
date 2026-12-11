"""Prepare the next captured int-result LF using current image authority.

Reuse the capacity/owner/compiler/source admission API without version/count/PC
rewriting. A previous unsupported-family report is not a source qualification:
the capture is taken from the current actual frontier and qualified anew.
"""
from pathlib import Path
import argparse
import importlib.util
import json

ROOT = Path(__file__).resolve().parents[1]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


BASE = load('int_prepare_common', ROOT / 'scripts/generated-reference-void-prepare.py')
F = load('int_prepare_contract', ROOT / 'scripts/derived-reference-lambdaform-int-source.py')
S = load('int_prepare_support_types', ROOT / 'scripts/derived-reference-lambdaform-int-support-source.py')
require, dimensions, planned_dimensions, owner_inventory, pe_admission = (
    F.require, BASE.dimensions, BASE.planned_dimensions, BASE.owner_inventory, BASE.pe_admission)


def captured_request(io, context, frontier):
    """Select the unique hash-pinned normalized observation in the frontier."""
    parent = context['actual_parent_ref']
    require(frontier['verified'] and frontier['actual_build'] == parent and
            frontier['actual_PE'] == context['current_PE'], 'Exact current frontier authority required')
    candidates = []
    for ref in frontier['inputs']:
        if Path(ref['path']).suffix.lower() != '.json' or ref['digest']['size'] > 1048576:
            continue
        value = io.read(ref)
        if isinstance(value, dict) and value.get('available') and value.get('complete_original_arguments_observed'):
            require(value.get('parent_build') == parent and value.get('classfile') == frontier['requested_Classfile'] and
                    value.get('actual_observation') == frontier['actual_request'],
                    'Normalized capture must retain the exact current parent, Classfile and raw observation')
            candidates.append(value)
    require(len(candidates) == 1, 'Unique immutable complete original request required')
    request, = candidates
    raw = io.read(frontier['actual_request'])
    proof = io.read(request['actual_observation_proof'])
    require(proof['verified'] and proof['actual_build'] == parent and proof['actual_PE'] == context['current_PE'] and
            proof['result'] == frontier['actual_request'], 'Actual observer proof must bind this image and raw request')
    require(all(request.get(key) == value for key, value in raw.items()),
            'Normalization must not alter any raw captured field')
    return request


_prepare, PREPARATION_SOURCE_INVERSE = F.H.project(BASE.prepare, [
    ("previous=io.read(context['state']['next_definition_source']);request=io.read(previous['capture'])",
     "frontier=io.read(context['state']['next_source']);request=captured_request(io,context,frontier)"),
    ("previous['class_file']==request['classfile']", "frontier['requested_Classfile']==request['classfile']"),
    ("kind='current_authority_reference_void_intake'", "kind='current_authority_reference_exact_int_intake'"),
], dict(F=F, captured_request=captured_request, __file__=__file__))


def prepare(io, context, output, parent_prototype, provenance_prototype, capacity=8):
    unit = context['units']['mhn-intrinsic-basic-signature-pool']
    types = S.check_current_types(io.checked(unit['assembly']).read_text(encoding='utf8'),
                                  context['namespace']['type_capacity'])
    ref = _prepare(io, context, output, parent_prototype, provenance_prototype, capacity)
    result = io.read(ref)
    result.update(current_canonical_types=types, current_BSPC_Source=unit['assembly'],
                  common_preparation_source=io.artifact(BASE.__file__),
                  preparation_Source_inverse=PREPARATION_SOURCE_INVERSE)
    result['inputs'] += [io.artifact(BASE.__file__), io.artifact(S.__file__),
                         unit['assembly'], context['state']['next_source']]
    for pin in result['inputs']:
        io.checked(pin)
    return io.save(Path(output) / 'int-preparation-a.json', result)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('context-module', 'output', 'parent-prototype', 'provenance-prototype'):
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--capacity', type=int, default=8)
    args = parser.parse_args()
    io = load('int_prepare_current_context', args.context_module)
    ref = prepare(io, io.context(), args.output, args.parent_prototype, args.provenance_prototype, args.capacity)
    print(json.dumps(dict(verified=True, preparation=ref)), flush=True)


if __name__ == '__main__':
    main()
