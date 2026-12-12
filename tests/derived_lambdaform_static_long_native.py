"""Execute original static-long Code and ClassData with controlled ASM peers.

The original Classfile is emitted by the self-authored compiler. Peer helpers
do not execute original MethodHandle objects, a managed heap, GC or the game.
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


BASE = load('static_long_native_typed_arguments', ROOT/'tests/derived_lambdaform_static_key_native.py')
F = load('static_long_native_original_Code', ROOT/'scripts/derived-lambdaform-static-long-source.py')
V, H = BASE.V, BASE.H
peers, PEER_SOURCE_INVERSE = H.project(V.peers, [], dict(F=F))
changes = [(row['before'], row['after']) for row in BASE.RUN_SOURCE_INVERSE['edits']]
changes += [
    ('for bits in(0,1,0xffffffff,0x7fffffff,0x80000000,0xfedcba9880000001):',
     'for bits in(0,1,0xffffffff,0x100000000,0xffffffff00000000,0x7fffffffffffffff,0x8000000000000000,0xffffffffffffffff,0xfedcba9880000001):'),
    ("'int_bits_'+str(bits)", "'long_bits_'+str(bits)"),
    ('result==bits&0xffffffff', 'result==bits'),
    ("g['key_return'].value==109940", "g['key_return'].value==109941"),
]
run, RUN_SOURCE_INVERSE = H.project(V.run, changes,
    dict(F=F, peers=peers, _arguments=BASE._arguments,
         _expected_arguments=BASE._expected_arguments, __file__=__file__))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('namespace', 'compiled', 'output'):
        parser.add_argument('--'+name, type=Path, required=True)
    run(parser.parse_args())
