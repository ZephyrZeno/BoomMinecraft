"""Bind typed SAM member metadata to the current independent Class validator.

Member generation uses the mature complete member projector directly. Its
validator and indexed reader must both belong to this typed-Class profile;
the older module-only entry point retains its original domain.
"""
from pathlib import Path
import importlib.util

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('typed_SAM_member_runtime', ROOT / 'scripts/normal-lambda-static-primitive-sam-runtime-source.py')
R = importlib.util.module_from_spec(spec); spec.loader.exec_module(R)
C, F, clone, _members = R.C, R.F, R.clone, R._members


def members(sources, records, namespace, assemblies, type_ids, nestmate_proof):
    validator = R.validator(sources.summary['class_literals']['index'])
    return clone(R.BASE.members, F=F, normal_record=validator, _members=_members)(
        sources, records, namespace, assemblies, type_ids, nestmate_proof)
