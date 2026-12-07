"""Project three legacy Windows NIO kernels onto the current Context32 ABI.

Context32+16 is the pending Java throwable. Context32+24 is opaque execution
metadata and may be nonzero during every original Java call. Preserve old
source files so historical receipts remain reproducible.
"""
from pathlib import Path
import importlib.util

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('nio_context_source_io', ROOT/'scripts/original-source-delta.py')
A = importlib.util.module_from_spec(spec)
spec.loader.exec_module(A)
SPECS = {
    'dispatcher': ('windows_nio_dispatcher_ids.asm.inc', 3),
    'attributes': ('windows_nio_file_attributes.asm.inc', 3),
    'error': ('windows_nio_throw_error.asm.inc', 4),
}


def project(previous, family):
    A.require(family in SPECS, 'Exactly one qualified legacy NIO family required')
    filename, expected = SPECS[family]
    kernel = ROOT/'native/providers'/filename
    before = kernel.read_text(encoding='utf8')
    A.require(previous.count(before) == 1, 'Complete original NIO kernel required exactly once')
    old, new = ' cmp QWORD PTR [rbx+24],0\n', ' cmp QWORD PTR [rbx+16],0\n'
    A.require(before.count(old) == expected, 'Exact legacy Context guard inventory required')
    after = before.replace(old, new)
    current = previous.replace(before, after, 1)
    proof = dict(verified=True, family=family, kernel=A.artifact(kernel),
                 legacy_kernel=before, projected_kernel=after, guards=expected,
                 Context_pending_offset=16, Context_opaque_offset=24,
                 opaque_metadata_preserved=True,
                 scope='Only legacy pending-exception predicates; no field rows, calls, roots or Java Code changed')
    A.require(restore(current, proof) == previous, 'Whole legacy Source inverse required')
    return current, proof


def restore(current, proof):
    A.require(proof.get('verified') and proof.get('family') in SPECS, 'Qualified NIO ABI projection required')
    filename, count = SPECS[proof['family']]
    kernel = ROOT/'native/providers'/filename
    A.require(A.artifact(kernel) == proof['kernel'], 'Unchanged original kernel required')
    before = kernel.read_text(encoding='utf8')
    old, new = ' cmp QWORD PTR [rbx+24],0\n', ' cmp QWORD PTR [rbx+16],0\n'
    A.require(before == proof['legacy_kernel'] and before.count(old) == count == proof['guards'], 'Exact original guard Source required')
    after = before.replace(old, new)
    A.require(after == proof['projected_kernel'] and current.count(after) == 1, 'Whole projected kernel required exactly once')
    A.require((proof['Context_pending_offset'], proof['Context_opaque_offset']) == (16, 24), 'Current Context32 ABI required')
    return current.replace(after, before, 1)
