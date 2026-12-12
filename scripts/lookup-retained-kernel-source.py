"""Re-admit a previously paired definition kernel after other units changed.

A clean image may retain a kernel for several links. Require its exact object
on every edge, a fresh relocation check against the selected executable and
the original native validator tests. The diagnostic must replace its own unit.
"""
from pathlib import Path
import importlib.util


def load(name):
    spec = importlib.util.spec_from_file_location('retained_'+name, Path(__file__).with_name(name+'.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


CAP = load('lookup-named-class-capacity-source')
REQUEST = load('lookup-hidden-request-source')
H = load('normal-lambda-initializer-source')
K, require = CAP.K, CAP.require


def owners(io, image, role, obj, inputs):
    seen = set()
    diagnostic = 'clean_actual' in image
    while True:
        require(image['verified'] and image['objects'].count(obj) == 1,
                'The retained object must be unique in every image')
        rows = [u for u in image['changed_units'] if u['role'] == role]
        if rows:
            require(len(rows) == 1 and rows[0]['object'] == obj and rows[0]['complete_COFF_equal'],
                    'Exact paired definition owner required')
            return rows
        require(not diagnostic and image.get('parent'), 'Missing direct diagnostic or retained owner')
        parent = image['parent']
        key = parent['digest']['sha256']
        require(key not in seen, 'Cycle in definition kernel provenance')
        seen.add(key)
        inputs.append(parent)
        image = io.read(parent)


def verify_record(io, target, capture):
    inputs = []

    def retained(image, obj):
        return owners(io, image, REQUEST.KERNEL, obj, inputs)

    verify, inverse = H.project(REQUEST.verify_record, [
        ("units = [u for u in image['changed_units'] if u['role'] == KERNEL]",
         "units = retained(image, obj)")], dict(retained=retained))
    observed, pins = verify(io, target, capture)
    return observed, pins + inputs + [io.artifact(__file__), io.artifact(H.__file__)], inverse


def admit(io, context, origin, evidence_ref):
    old = CAP.admit(io, origin)
    proof = io.read(evidence_ref)
    target, namespace = context['actual_parent_ref'], context['namespace_ref']
    current = context['current_PE']
    build, pe, ns = io.read(target), io.read(current), context['namespace']
    require(proof['original_capacity'] == old and old['actual_build'] == origin['actual_parent_ref']
            == proof['inherited_kernel_build'] and old['verified'] and old['count_validator_unchanged_by_lookup'],
            'Original tested definition pair required')
    require(pe['verified'] and pe['complete_named_relocation_closure'] and proof['actual_PE'] == current
            and proof['actual_build'] == pe['actual_build'] == target
            and proof['namespace'] == build['namespace'] == pe['namespace'] == namespace
            and proof['EXE'] == pe['EXE'] == build['EXE']
            and proof['linked_object_count'] == pe['linked_object_count'] == len(build['objects'])
            and build == context['build'] and ns == io.read(namespace),
            'Selected PE, namespace, object graph and capacity replay differ')
    records = proof['lookup_records']
    pair = {K.KERNEL: old['kernel'], K.SERVICE: old['named_lookup_service']}
    require(set(records) == set(pair) and len(proof['records']) == 2 and
            all(proof['records'].count(ref) == 1 for ref in records.values()) and
            proof['retained_companion'] == pair[K.SERVICE], 'Both retained materializations required')
    CAP.verify_link(proof, io.read(records[K.KERNEL]), io.read(records[K.SERVICE]), context['units'])
    inputs = [evidence_ref, current, target, namespace, origin['state_ref'], io.artifact(__file__),
              *old['inputs'], *proof['inputs']]
    for role, obj in pair.items():
        history = []
        row, = owners(io, build, role, obj, history)
        require(old['actual_build'] in history and all(
            row[key] == context['units'][role][key] == origin['units'][role][key]
            for key in ('object', 'canonical_object', 'assembly', 'canonical_assembly')),
            'The selected definition pair must descend unchanged from the tested build')
        inputs.extend(history)
    templates, slots = len(ns['templates']), len(ns['all_slots'])
    require(old['installed_templates'] <= templates < old['template_limit']
            and old['installed_slots'] <= slots < old['slot_limit'], 'No native bank capacity remaining')
    for ref in inputs:
        io.checked(ref)
    return dict(old, actual_build=target, actual_PE=current, namespace=namespace, evidence=evidence_ref,
                installed_templates=templates, installed_slots=slots, inputs=inputs)
