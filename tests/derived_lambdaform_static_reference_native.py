"""Run compiled Object-returning static LambdaForms with controlled ASM peers.

Use actual addresses of live fixture allocations. This checks null, pointer
width, argument order, initialization and errors, without a managed heap.
"""
import argparse
import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


BASE = load('reference_native_arguments', ROOT/'tests/derived_lambdaform_static_key_native.py')
F = load('reference_native_code', ROOT/'scripts/derived-lambdaform-static-reference-source.py')
V, H = BASE.V, BASE.H
peers, PEER_SOURCE_INVERSE = H.project(V.peers, [], dict(F=F))
changes = []
for row in BASE.RUN_SOURCE_INVERSE['edits']:
    expr = row['after'].replace("g['virtual_result'].value=0x80000001", "g['virtual_result'].value=T.addressof(data)")
    changes.append((row['before'], expr.replace('result==0x80000001', 'result==T.addressof(data)')))
changes += [
    ('for bits in(0,1,0xffffffff,0x7fffffff,0x80000000,0xfedcba9880000001):',
     """references=[0]+[T.addressof(v) for v in values]
            assert all(address>0xffffffff for address in references[1:])
            for i_ref,bits in enumerate(references):"""),
    ("'int_bits_'+str(bits)", "'reference_'+str(i_ref)"),
    ('result==bits&0xffffffff', 'result==bits'),
    ("g['key_return'].value==109940", "g['key_return'].value==4591"),
    ("g['virtual_result'].value=0x80000001;good(entry,'cold_ClassData_then_virtual',call(entry,context)==0x80000001",
     "g['virtual_result'].value=T.addressof(data);good(entry,'cold_ClassData_then_static',call(entry,context)==T.addressof(data)"),
]
run, RUN_SOURCE_INVERSE = H.project(V.run, changes,
    dict(F=F, peers=peers, _arguments=BASE._arguments, _expected_arguments=BASE._expected_arguments,
         __file__=__file__))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('namespace', 'compiled', 'output'):
        parser.add_argument('--'+name, type=Path, required=True)
    run(parser.parse_args())
