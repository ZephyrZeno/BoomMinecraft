"""Read back the generated long call from each linked hidden caller."""
from pathlib import Path
import importlib.util


spec = importlib.util.spec_from_file_location('linked_hidden_calls',
                                             Path(__file__).with_name('lookup-hidden-linked-signatures.py'))
L = importlib.util.module_from_spec(spec)
spec.loader.exec_module(L)
require = L._require


def verify(io, image, symbols, namespace, review):
    ns = io.read(namespace)
    table = io.read(review['new_BSPC'])
    require(review['verified'] and review['raw_MHSI'] and not review['complete_BSGN']
            and review['all_original_CP_and_PC_occurrences_checked'] and review['namespace'] == namespace
            and table['type_capacity'] == ns['type_capacity'] == review['full_batch_type_domain']
            and len(review['groups']) == 1, 'Selected namespace and raw signature review required')
    group, = review['groups']
    declaration = group['group']
    carrier = io.read(group['carrier'])
    require(group['source_family'] == 'long' and declaration['definition_source'] == ns['definition_source']
            and declaration['Classfile'] == ns['class_file'] and declaration['namespace'] == namespace
            and carrier['namespace'] == namespace and carrier['raw_Classfile'] == ns['class_file']
            and group['requests'] == review['requests'], 'Same original definition and compiler slots required')
    expected = {(r['caller'], r['CP']): r for r in review['requests']}
    require(len(expected) == len(review['requests']) == len(carrier['slots']) == len(ns['slots']) > 0,
            'One distinct raw call per hidden class required')
    records = []
    for slot, compiled in zip(ns['slots'], carrier['slots']):
        cid = slot['type_id']
        require(slot['template_index'] == declaration['template_index'] and
                cid == compiled['definition']['runtime_type_id'] and len(compiled['call_sites']) == 1,
                'One source-bound call site per reservation required')
        site, = compiled['call_sites']
        key = cid, site['constant']
        require(key in expected and site['caller_type_id'] == cid and
                site['invocation_descriptor'] == '(Ljava/lang/Object;I)J' and
                site['user_parameter_type_ids'] == [4591, 109940] and site['return_type_id'] == 109941 and
                site['raw_parameter_type_ids'] == [4941, 4591, 109940] and
                site['occurrences'] == expected[key]['original_call_PCs'],
                'Exact call-site argument order, caller, result and PCs required')
        address = L._request(image, symbols, site['label'])
        row = L._spread(image, address, site, expected.pop(key), table)
        records.append(dict(row, label=site['label'], RVA=address, caller=cid, CP=site['constant']))
    require(not expected and len({r['label'] for r in records}) == len(records) ==
            len({r['RVA'] for r in records}), 'Every distinct raw call must be present in the linked image')
    return records
