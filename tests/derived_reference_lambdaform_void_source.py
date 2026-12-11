"""Replay original void dataflow and reject invalid defining/source domains."""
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


F = load('void_reference_source_contract', ROOT / 'scripts/derived-reference-lambdaform-void-source.py')
T = load('void_reference_source_existing_tests', ROOT / 'tests/derived_reference_lambdaform_source.py')
_run, SOURCE_INVERSE = F.H.project(T.run, [
    ("len(ns['all_named_additions'])==3", "len(ns['all_named_additions'])==12"),
    ("('primitive return',shape['return_PC'],[172])", "('primitive return',shape['return_PC'],[172]),('Object return',shape['return_PC'],[176])"),
], dict(F=F, A=F.A, __file__=__file__))


def run(args):
    source = F.N.read(F.A.artifact(args.source))
    proof = F.N.read(source['definition_source'])
    raw = F.C.I.Source(F.A.checked(proof['class_file']).read_bytes())
    shape = F.entry_shape(raw)
    effects = shape['result_expression']['void_effects']
    assert len(effects) == len(shape['invoke_PCs']) >= 2
    sites = {site['constant']: site for site in shape['invoke_sites']}
    assert sites[effects[-1]['invoke_constant']]['invocation_descriptor'].endswith(')V')
    # The intermediate result can occur at either argument position. Preserve
    # the original expression rather than encoding one particular permutation.
    assert any(argument in effects[:-1] for argument in effects[-1]['arguments'])
    assert shape['used_parameter_locals'] == [0, 1, 2] and shape['expected_reference_maps'][-1]['operand_values'] == []
    try:
        F.BASE.entry_shape(raw)
    except ValueError:
        pass
    else:
        raise AssertionError('The unchanged Object-result rule accepted a void entry')
    _run(args)
    path = args.output / 'verification.json'
    value = json.loads(path.read_bytes())
    value.update(void_result_and_ordered_effect_expressions_checked=True, intermediate_argument_position_discovered=True,
        previous_Object_rule_still_rejects_void=True,
        source_suite_inverse=SOURCE_INVERSE)
    value['inputs'].append(F.A.artifact(T.__file__))
    for ref in value['inputs']:
        F.A.checked(ref)
    path.write_text(json.dumps(value, indent=2) + '\n', encoding='utf8')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source', type=Path, required=True)
    parser.add_argument('--regression-source', type=Path, nargs='*', default=[])
    parser.add_argument('--output', type=Path, required=True)
    run(parser.parse_args())
