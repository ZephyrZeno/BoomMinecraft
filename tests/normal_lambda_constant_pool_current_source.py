"""Qualify generated Class constants without requiring a particular array site."""
from pathlib import Path
import argparse, importlib.util, json

ROOT = Path(__file__).resolve().parents[1]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


A = load('current_CP_test_pins', ROOT / 'scripts/original-source-delta.py')
F = load('current_CP_test_resolution', ROOT / 'scripts/normal-lambda-constant-pool-bindings-source.py')
CP = load('current_CP_test_pool', ROOT / 'scripts/normal-constant-pool-source.py')


def run(args):
    inputs = []

    def pin(ref):
        path = A.checked(ref)
        if ref not in inputs:
            inputs.append(ref)
        return path

    sr = A.artifact(args.source); source = json.loads(pin(sr).read_bytes())
    ns = json.loads(pin(source['namespace']).read_bytes())
    prefix = json.loads(pin(ns['base_prefix']).read_bytes())
    normal = json.loads(pin(source['normal_proof']).read_bytes())
    assert source['verified'] and normal['namespace'] == source['namespace']
    facts, rejected = [], []
    with F.C.S.base_scope(Path(prefix['base']['batch']), Path(prefix['base']['plan'])):
        sources = F.C.Sources(Path(prefix['base']['batch']), Path(prefix['base']['plan']))
        for g in ns['new_normal_additions']:
            entries = CP.parse_class_pool(pin(g['class_file']).read_bytes())['entries']
            names = {entries[one][2] for tag, _, one, _ in entries if tag == 7}
            assert names
            for name in sorted(names):
                ident, proof = F.resolve(sources, g, name)
                if name == g['contract']['generated_name']:
                    assert ident == g['type_id']
                elif name.startswith('['):
                    assert ident == sources.ty(g['origin']['loader'], name)['id']
                else:
                    assert ident == sources.lookup(g['origin']['loader'], name)['id']
                descriptor = name if name.startswith('[') else 'L' + name + ';'
                expected = normal['per_record'][str(g['type_id'])]['type_ids']
                if descriptor in expected:
                    assert expected[descriptor] == ident
                facts.append(dict(owner=g['type_id'], **proof))
        sample = ns['new_normal_additions'][0]
        for name in ('', '[V', '[Q', '[Lmissing/OriginalType;', 'missing/OriginalType'):
            try:
                F.resolve(sources, sample, name)
            except ValueError:
                rejected.append(name)
            else:
                raise AssertionError('Accepted invalid Class ' + name)
        pin(sources.summary['runtime_metadata']['index'])
    for module in (A, F, F.C, CP):
        pin(A.artifact(module.__file__))
    pin(A.artifact(__file__))
    for ref in inputs:
        A.checked(ref)
    out = args.output.resolve(); assert out.is_relative_to(ROOT / '.boom') and not out.exists()
    out.mkdir(parents=True); path = out / 'verification.json'
    path.write_text(json.dumps(dict(verified=True, source=sr, namespace=source['namespace'],
        bindings=facts, rejected=rejected, complete_actual_Class_constants=True,
        new_type_IDs_allocated=0, inputs=inputs, inputs_before_after_equal=True,
        Source_only=True, full_game_ready=False), indent=2) + '\n', encoding='utf8')
    print(json.dumps(dict(verified=True, bindings=len(facts), refusals=len(rejected), receipt=A.artifact(path))), flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('source', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    run(parser.parse_args())
