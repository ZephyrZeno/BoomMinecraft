"""Prepare original long MH flow using actual-image and compiler admission."""
from pathlib import Path
import importlib.util
import types

ROOT = Path(__file__).resolve().parents[1]


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, ROOT/'scripts'/filename)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


BASE = load('reference_long_prepare_common', 'generated-reference-typed-prepare.py')
F = load('reference_long_prepare_contract', 'derived-lambdaform-reference-long-source.py')
S = load('reference_long_prepare_types', 'derived-lambdaform-reference-long-support-source.py')
require, dimensions, planned_dimensions, owner_inventory, pe_admission, captured_request = (
    F.require, BASE.dimensions, BASE.planned_dimensions, BASE.owner_inventory,
    BASE.pe_admission, BASE.captured_request)
_prepare = types.FunctionType(BASE._prepare.__code__, dict(
    BASE._prepare.__globals__, F=F, __file__=__file__), BASE._prepare.__name__,
    BASE._prepare.__defaults__)


def prepare(io, context, output, parent_prototype, provenance_prototype, capacity=8):
    unit = context['units']['mhn-intrinsic-basic-signature-pool']
    canonical = S.check_current_types(io.checked(unit['assembly']).read_text('utf8'),
                                      context['namespace']['type_capacity'])
    ref = _prepare(io, context, output, parent_prototype, provenance_prototype, capacity)
    result = io.read(ref)
    result.update(kind='current_authority_long_MH_intake', current_canonical_types=canonical,
                  current_BSPC_Source=unit['assembly'],
                  shared_preparation_Source_inverse=BASE.BASE.PREPARATION_SOURCE_INVERSE)
    result['inputs'] += [io.artifact(module.__file__) for module in (BASE, BASE.BASE, S, F)]
    result['inputs'] += [unit['assembly'], context['state']['next_source']]
    for pin in result['inputs']:
        io.checked(pin)
    return io.save(Path(output)/'long-reference-preparation-a.json', result)
