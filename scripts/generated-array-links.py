"""Generate a proxy's retained array links and verify the linked Win64 records."""
import importlib.util
from pathlib import Path
import struct


spec = importlib.util.spec_from_file_location(
    'proxy_arrays', Path(__file__).with_name('generated-array-bindings.py'))
A = importlib.util.module_from_spec(spec)
spec.loader.exec_module(A)
need = A.need


def bind(template, proofs, save, *, namespace, class_source, catalogue, metadata,
         classes, inputs):
    """Turn qualified catalogue rows into the compiler's binding format.

    save(name, value) returns a content-addressed file reference. A replay
    can compare with existing files by supplying a compare-only callback.
    """
    by_name = {proof['row']['descriptor']: proof for proof in proofs}
    wanted = A.descriptors(template)
    need(len(proofs) == len(by_name) and set(wanted) == by_name.keys(),
         'Array proofs must exactly cover the original descriptors')
    ids = set()
    pending = []
    for desc in wanted:
        proof = by_name[desc]
        row = proof['row']
        uid, component = row['runtime_type_id'], row['component_type_id']
        ty = proof['array_type']
        need(type(uid) is int and type(component) is int and uid not in ids and
             0 <= uid < 2**32 and 0 <= component < 2**32 and uid != component and
             (ty['id'], ty['parent_component'], ty['name']) == (uid, component, desc)
             and proof['runtime']['type_id'] == uid and row['metadata_pointer'] == f'boom_t{uid}',
             'Inconsistent array identity')
        ids.add(uid)
        need(proof['verified'] is True and proof['source_epoch'] == template['parent']['source_epoch'],
             'Array proof is from another template generation')
        pending.append((uid, component, desc, proof))

    result = []
    for uid, component, desc, proof in pending:
        source = save(f'array-{uid}.json', dict(
            proof, actual_namespace=namespace, actual_Class_Source=class_source,
            original_array_catalogue=catalogue, original_metadata=metadata, inputs=inputs))
        dependency = save(f'array-delegation-{uid}.json', dict(
            A.resolution(template, proof, source), current_original_catalogue=classes,
            actual_namespace=namespace))
        result.append(dict(descriptor=desc, runtime_type_id=uid, component_type_id=component,
                           source_proof=source, metadata_pointer='/row', loader_resolution=dependency))
    return result


def prepare(io, context, template, originals, classes, save):
    """Resolve all array uses using the current namespace and original metadata."""
    wanted = A.descriptors(template)
    if not wanted:
        return []
    summary = context['summary']
    metadata = summary['runtime_metadata']['index']
    catalogue = summary['array_types']
    source = context['units']['Class-identities-and-names']['assembly']
    namespace = context['namespace_ref']
    class_list = context['prefix']['base']['source_classes']
    data = A.catalogue(io.checked(catalogue), set(wanted), io.checked(metadata))
    proofs = A.qualify(template, classes, originals, data, summary['class_literals'],
                       io.checked(source).read_text('utf8'))
    inputs = [io.artifact(module.__file__) for module in (A, A.N, A.R)]
    inputs.extend([metadata, catalogue, source, namespace, class_list])
    return bind(template, proofs, save, namespace=namespace, class_source=source,
                catalogue=catalogue, metadata=metadata, classes=class_list, inputs=inputs)


def symbols(bindings):
    """Return the exact set of public labels needed from a link map."""
    names = {'boom_java_class_records'} if bindings else set()
    for binding in bindings:
        for key in ('runtime_type_id', 'component_type_id'):
            names.add(f"boom_t{binding[key]}")
    return names


def verify(image, addresses, template, plan, read, *, namespace, classes):
    """Check the linked TYPE header, Class row and loader proof for every use.

    read(ref) must verify the artifact digest. addresses contains RVAs from
    the link map for image. The original link plan refers to the namespace
    in which the proxy was compiled, before its own type was appended.
    """
    bindings = plan['retained_arrays']
    need(plan['template_key'] == template['key'], 'Wrong link template')
    need(sorted(b['descriptor'] for b in bindings) == A.descriptors(template),
         'Array links do not match the template')
    required = symbols(bindings)
    need(required <= addresses.keys() and
         len({addresses[s] for s in required}) == len(required), 'Missing or aliased array labels')
    root = plan['object_type']
    seen = set()
    for binding in bindings:
        source = binding['source_proof']
        proof = read(source)
        row = proof['row']
        uid, cid = row['runtime_type_id'], row['component_type_id']
        need(type(uid) is int and type(cid) is int and uid not in seen and
             0 <= uid < 2**32 and 0 <= cid < 2**32 and uid != cid and
             all(binding[key] == row[key] for key in ('descriptor', 'runtime_type_id', 'component_type_id'))
             and binding['metadata_pointer'] == '/row' and row['metadata_pointer'] == f'boom_t{uid}'
             and proof['actual_namespace'] == namespace, 'Stale array binding')
        seen.add(uid)
        expected = dict(A.resolution(template, proof, source), current_original_catalogue=classes,
                        actual_namespace=namespace)
        need(read(binding['loader_resolution']) == expected, 'Changed array loader resolution')
        loader, module = row['loader_slot'], row['module_slot']
        defining = proof['component_module']
        need((loader, module) == (defining['loader'], defining['id']) and
             loader == A.N.LOADERS[row['loader']] and (loader == 0) == (module == 0),
             'Array module does not match the defining loader')
        addr = addresses[f'boom_t{uid}']
        component = image.base + addresses[f'boom_t{cid}']
        need(image.at(addr, 24) == struct.pack('<4IQ', 0x54595045, 1, 3, 0, component),
             'Array TYPE or component pointer changed')
        slot = addresses['boom_java_class_records'] + uid * 48
        need(image.at(slot, 48) == struct.pack('<Q8IQ', image.base + addr, cid, root, loader,
                                              module, int(loader == 0), 0, 0, 0, 0),
             'Linked array Class record changed')
    return len(seen)
