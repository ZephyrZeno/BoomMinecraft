"""Apply the Java stack policy to an ordered, unmodified MASM build.

The build system supplies the original source and a paired assembler or its
content-addressed cache. Keep the logical source owners separate from this
per-image projection, so later method additions do not stack transformations.
"""
from hashlib import sha256
import importlib.util
from pathlib import Path
import re
import struct


spec = importlib.util.spec_from_file_location(
    'java_stack_source', Path(__file__).with_name('java-stack-budget-source.py'))
SOURCE = importlib.util.module_from_spec(spec)
spec.loader.exec_module(SOURCE)
require = SOURCE.require
# Compare [rcx/rbx+12] with 128 followed by unsigned jae, short or near.
# Reject previously specialized inputs, whose fast path now branches below.
COMPARE = re.compile(rb'\x81[\x79\x7b]\x0c\x80\x00\x00\x00(\x73|\x0f\x83|\x72|\x0f\x82)')


def inventory(coff):
    """Count candidates only in executable sections of the input AMD64 COFF."""
    require(len(coff) >= 20, 'Missing COFF header')
    cpu, count, _, _, _, optional, _ = struct.unpack_from('<HHIIIHH', coff)
    first = 20 + 40 * count
    require(cpu == 0x8664 and count and not optional and first <= len(coff),
            'Expected an AMD64 object with a complete section table')
    total = 0
    for h in range(20, first, 40):
        if not struct.unpack_from('<I', coff, h + 36)[0] & 0x20000000:
            continue
        size, at = struct.unpack_from('<II', coff, h + 16)
        if not size:
            continue
        require(first <= at and at + size <= len(coff), 'Truncated COFF code section')
        for match in COMPARE.finditer(coff, at, at + size):
            require(match[1] in (b'\x73', b'\x0f\x83'), 'Expected an unprojected assembly input')
            total += 1
    return total


def _retained(previous, outputs):
    """Validate the ordered mapping from a verified parent build, before emitting code."""
    originals, plan = previous
    require(len(outputs) >= len(originals), 'Cannot truncate the parent build')
    projected = plan['objects']
    rows = {}
    helper = None
    total = 0
    digest = sha256(SOURCE.STACK_CHECK).hexdigest()
    for row in plan['changes']:
        index, policy = row['index'], row['policy']
        if index is None:
            require(helper is None and policy == dict(sites=0, projected_sha256=digest)
                    and projected and row['object'] and row['object'] == projected[-1], 'Wrong stack helper')
            helper = row
            continue
        require(type(index) is int and 0 <= index < len(originals) and index not in rows
                and index < len(projected) and row['object'] == projected[index] != originals[index],
                'Invalid parent slot or duplicate specialization')
        require(policy['helper_sha256'] == digest and policy['fast_depth'] == SOURCE.FAST_DEPTH
                and policy['max_depth'] == SOURCE.MAX_DEPTH and policy['min_remaining'] == SOURCE.MIN_REMAINING
                and policy['sites'] > 0 and sum(policy['registers'].values()) == policy['sites'],
                'Cannot reuse a different stack policy')
        rows[index] = row
        total += policy['sites']
    require(total == plan['sites'] and bool(total) == bool(helper)
            and len(projected) == len(originals) + bool(helper)
            and all(i in rows or projected[i] == obj for i, obj in enumerate(originals)),
            'Incomplete parent projection')
    return {i: row for i, row in rows.items() if outputs[i] == originals[i]}, helper


def assemble(objects, read_object, read_source, paired, *, previous=None):
    """Preserve object order. The assembler returns a reference and two COFF digests.

    read_source receives the object index and reference so equal filenames in
    separate input directories cannot select the wrong logical owner. The
    helper uses index None. All assembler outputs must be tied to these exact
    source bytes. Checks on the fully linked machine code run separately.

    For incremental builds pass (original_objects, verified_plan) as previous.
    References must be immutable and content-addressed. read_object verifies
    those identities, including reused outputs. Replacements keep their slot,
    additions precede the single helper. Never feed a projected object back
    through the emitter as if it were an original.
    """
    outputs, changes = list(objects), []
    retained, prior_helper = _retained(previous, outputs) if previous else ({}, None)
    sites = 0

    def build(index, code, policy):
        receipt = paired(index, code)
        digest = receipt['normalized_sha256']
        require(re.fullmatch('[0-9a-f]{64}', digest)
                and digest == receipt['paired_sha256']
                and receipt['projected_sha256'] == policy['projected_sha256'],
                'Paired assembly or source identity mismatch')
        target = receipt['object']
        require(target, 'Missing assembled object')
        changes.append(dict(index=index, policy=policy, object=target))
        return target

    for index, obj in enumerate(outputs):
        count = inventory(read_object(obj))
        if index in retained:
            row = retained[index]
            require(row['policy']['sites'] == count, 'Parent guard count differs from the original object')
            read_object(row['object'])
            outputs[index] = row['object']
            changes.append(row)
            sites += count
        elif count:
            code, policy = SOURCE.project(read_source(index, obj), count)
            outputs[index] = build(index, code, policy)
            require(outputs[index] != obj, 'Original object still selected after assembly')
            sites += count
    if sites and prior_helper:
        read_object(prior_helper['object'])
        outputs.append(prior_helper['object'])
        changes.append(prior_helper)
    elif sites:
        helper = SOURCE.STACK_CHECK
        outputs.append(build(None, helper, dict(sites=0, projected_sha256=sha256(helper).hexdigest())))
    return dict(objects=outputs, changes=changes, sites=sites)
