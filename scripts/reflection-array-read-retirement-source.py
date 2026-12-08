"""Retire only the two original Array read native diagnostic definitions.

The caller first qualifies methods against original Class bytes and the new
native provider/frames/pool against its actual source and paired COFF. This
source edit itself does not implement Java, link a graph or admit a provider.
"""
import importlib.util
from pathlib import Path


def _module(name):
    spec=importlib.util.spec_from_file_location('array_read_retirement_'+name,
        Path(__file__).with_name(name+'.py'))
    result=importlib.util.module_from_spec(spec);spec.loader.exec_module(result);return result


R=_module('reflection-array-read-source')
D=_module('original-diagnostic-retirement-source')


def project(before, methods):
    # The normal-frame renderer independently rejects other owners, operations,
    # access flags, signatures, method aliases and Java Code substitutions.
    R.normal_frames(methods)
    names=sorted(row['symbol']for row in methods)
    after,proof=D.retire(before,names,factories=set(),allowed_missing=set())
    if D.restore(after,proof)!=before or len(proof['retired'])!=2:
        raise ValueError('Exact reversible retirement of both Array read natives required')
    return after,dict(retirement=proof,original_native_methods=methods,
        only_declared_native_diagnostics_removed=True,whole_Source_inverse=True,
        all_other_Source_bytes_preserved=True,Java_methods_provided=0,
        runtime_admission_complete=False)
