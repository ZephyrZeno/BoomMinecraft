"""Check the selected Lookup kernel before reserving more hidden classes.

The capacity projection and the strong named Lookup projection are independent.
Replay both on the actual source. Only the original count validator is used in
the boundary fixture, so its entire procedure must survive the second edit.
"""
from pathlib import Path
import importlib.util
import os


def load(name):
    spec = importlib.util.spec_from_file_location('lookup_capacity_'+name, Path(__file__).with_name(name+'.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


B = load('hidden-capacity-bound-batch-source')
K = load('lookup-named-class-source')
C = B.CAPACITY
require = B.require


def project_kernel(original, limit):
    base, count = C.project_kernel(original, limit)
    source, lookup = K.project(K.KERNEL, base)
    before, after = C.procedures(base), C.procedures(source)
    require(before.keys() == after.keys() and
            [k for k in before if before[k] != after[k]] == ['hcd6_define0'] and
            before['hcd6_pool_valid'] == after['hcd6_pool_valid'],
            'Only defineClass0 may change after the count projection')
    return source, dict(count=count, lookup=lookup)


def restore(source, proof):
    return C.restore(K.restore(source, proof['lookup']), proof['count'])


def verify_link(pe, kernel, service, owners):
    """Check the actual cross-object call in the fully relocated image."""
    require(pe['verified'] and pe['complete_named_relocation_closure'] and
            pe['source_qualified_lookup_policy'] == 8, 'Complete Lookup image required')
    for role, record in [(K.KERNEL, kernel), (K.SERVICE, service)]:
        material = record['materialization']
        require(record['verified'] and record['EXE'] == pe['EXE'] and record['object'] == owners[role]['object']
                and material['verified'] and material['role'] == role and
                material['all_source_bound_COFF_sections_bytes_relocations_initial_BSS_and_unwind_materialized'],
                'Actual definition service materialization required')
    address = pe['known'][K.ENTRY]
    calls = [(target, role) for name, target, role in kernel['pending'] if name == K.ENTRY]
    require(type(address) is int and address > 0 and service['known'][K.ENTRY] == address and
            K.ENTRY in kernel['materialization']['external_symbols'] and calls == [(address, K.KERNEL)],
            'One exact call to the current named definition service required')


def admit(io, context):
    """Apply the original bank checks plus the Lookup service and fixture checks."""
    state = context['state']
    owners = context['units']
    evidence = io.read(state['current_native_capacity_PE'])
    pe = io.read(context['current_PE'])
    require(pe['actual_build'] == context['actual_parent_ref'] and pe['namespace'] == context['namespace_ref']
            and pe['EXE'] == context['build']['EXE'], 'Current image and namespace required')
    records = evidence['lookup_records']
    require(set(records) == {K.KERNEL, K.SERVICE} and all(pe['records'].count(r) == 1 for r in records.values()),
            'One materialization record per selected service required')
    kernel, service = (io.read(records[k]) for k in (K.KERNEL, K.SERVICE))
    verify_link(pe, kernel, service, owners)
    require(evidence['complete_current_retained_kernel_materialization'] == kernel['materialization'] and
            evidence['pending_resolved'] == pe['pending_resolved'], 'Current PE materialization required')

    single = io.read(state['current_native_capacity_machine'])
    machine_ref = single['paired_machine']
    machine = io.read(machine_ref)
    require(machine['verified'] and machine['complete_COFF_equal'] and
            machine_ref in context['build']['inputs'] and single['actual_build'] == context['actual_parent_ref']
            and single['namespace'] == context['namespace_ref'], 'Actual linked pair required')
    rows = {row['role']: row for row in machine['units']}
    require(len(rows) == len(machine['units']) == 2 and set(rows) == set(records)
            and single['units'] == [rows[K.KERNEL]], 'Selected kernel and companion service required')
    inputs = [machine_ref, *records.values(), io.artifact(__file__), io.artifact(K.__file__), io.artifact(K.FRAGMENT)]
    for role, row in rows.items():
        owner = owners[role]
        require(all(row[k] == owner[k] for k in ('object', 'assembly', 'canonical_object', 'canonical_assembly'))
                and row['complete_COFF_equal'] and context['objects'].count(row['object']) == 1
                and not os.path.samefile(io.checked(row['object']), io.checked(row['canonical_object'])),
                'Independent pair for the exact current owner required')
        require(io.checked(row['assembly']).read_bytes() == io.checked(row['canonical_assembly']).read_bytes(),
                'Canonical assembly differs')
        inputs.extend(row[k] for k in ('assembly', 'canonical_assembly', 'object', 'canonical_object'))
    old = rows[K.SERVICE]['original_assembly']
    expected, inverse = K.project(K.SERVICE, io.checked(old).read_text('ascii'))
    require(expected == io.checked(rows[K.SERVICE]['assembly']).read_text('ascii') and
            K.restore(expected, inverse) == io.checked(old).read_text('ascii'),
            'Whole bootstrap service replay required')
    inputs.append(old)

    fixture_ref = evidence['validator_fixtures']
    fixture = io.read(fixture_ref)
    tests = io.read(state['current_native_capacity_tests'])
    require(fixture['verified'] and fixture['production_machine'] == state['current_native_capacity_machine']
            and fixture_ref in tests['inputs'] and tests['entire_actual_pool_validator_executed'] and
            tests['all_inputs_immutable_and_canaries_intact'], 'Fresh controlled validator tests required')
    tested = {r['label']: r['actual_image'] for r in tests['results']}
    require(len(fixture['fixtures']) == len(tested) == 2 and set(tested) == {'old64', 'new512'} and
            {f['label'] for f in fixture['fixtures']} == set(tested), 'Both boundary fixtures required')
    for f in fixture['fixtures']:
        asm = io.checked(f['original_complete_kernel']).read_text('ascii')
        if f['label'] == 'new512':
            require(f['original_complete_kernel'] == rows[K.KERNEL]['assembly'], 'Selected new validator required')
        else:
            require(asm == C.original_kernel(), 'Original 64-template validator required')
        require(f['actual_image'] == tested[f['label']] and f['complete_nondebug_COFF_equal']
                and f['complete_PE_equal'] and len(f['units']) == 2 and
                io.checked(f['actual_image']).read_bytes() == io.checked(f['canonical_image']).read_bytes(),
                'Exact validator pair required')
        body = C.procedures(asm)['hcd6_pool_valid']
        require(f['actual_validator_source'].rstrip('\n') == body and all(
                C.procedures(io.checked(u['assembly']).read_text('ascii'))['hcd6_pool_valid'] == body
                for u in f['units']), 'Only the selected whole validator can supply the native test evidence')
    inputs.extend([fixture_ref, *fixture['inputs'], *tests['inputs']])
    for ref in inputs:
        io.checked(ref)
    capacity = B.shadow(C, project_kernel=project_kernel, restore=restore)
    binding = B.clone(B.admit, CAPACITY=capacity)(io, context)
    return dict(binding, inputs=binding['inputs'] + inputs, named_lookup_service=rows[K.SERVICE]['object'],
                count_validator_unchanged_by_lookup=True)
