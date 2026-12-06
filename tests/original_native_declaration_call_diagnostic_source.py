"""Retain native-declaration checks for both original instance and static calls."""
from pathlib import Path
import argparse
import importlib.util
ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('native_call_declaration_frozen_tests',ROOT/'tests/original_native_declaration_diagnostic_source.py')
OLD = importlib.util.module_from_spec(spec)
spec.loader.exec_module(OLD)
spec = importlib.util.spec_from_file_location('native_call_declaration_current_source',ROOT/'scripts/original-native-call-declaration-diagnostic-source.py')
N = importlib.util.module_from_spec(spec)
spec.loader.exec_module(N)
run,SOURCE_INVERSE = OLD.N.H.project(OLD.run,[
    ("reject('instance opcode relabel',lambda r:r[0]['binding'].update(opcode=182))",
     "reject('call opcode relabel',lambda r:r[0]['binding'].update(opcode=184 if rows[0]['binding']['opcode']==182 else 182))")],
    dict(__file__=__file__,N=N))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('original','frontiers','namespace','diagnostics','output'):
        parser.add_argument('--'+name,type=Path,required=True)
    run(parser.parse_args())
