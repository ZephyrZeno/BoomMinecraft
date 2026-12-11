"""Requalify an older definition service after the exact ASM JRT append.

Build-time evidence only. The caller must still join both sources to the
actual COFF owners; this module neither admits a Class nor changes a runtime.
"""
import hashlib
import importlib.util
from pathlib import Path

_spec = importlib.util.spec_from_file_location(
    'retained_definition_JRT', Path(__file__).with_name('runtime-module-class-loading-source.py'))
S = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(S)


def qualify_extension(previous, current, projection):
    """Require a canonical whole-TU projection, not merely matching old PROCs."""
    S.need(isinstance(previous, str) and isinstance(current, str)
        and isinstance(projection, dict), 'Complete sources and inverse required')
    expected, canonical = S.project_definition(previous)
    S.need(projection == canonical, 'Exact canonical JRT source inverse required')
    S.need(current == expected and S.restore(current, projection) == previous,
        'Whole current service must equal the canonical ASM append')
    old_procs, new_procs = S.procedures(previous), S.procedures(current)
    S.need(set(new_procs) - set(old_procs) == {S.ENTRY}
        and all(new_procs[name] == body for name, body in old_procs.items()),
        'Only the independent JRT entry may be added')
    return dict(verified=True, Source_only=True,
        previous_SHA256=hashlib.sha256(previous.encode()).hexdigest(),
        current_SHA256=hashlib.sha256(current.encode()).hexdigest(),
        original_PROCs_preserved=len(old_procs), added_PROCs=[S.ENTRY],
        whole_TU_inverse=True, original_native_defineClass1_unchanged=True,
        policy_grants=0, new_oop_roots=0, actual_graph_installed=False,
        Class_defined=False, full_game_ready=False)
