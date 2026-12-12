"""Match each linked MH request with its original bytecode and compiler output."""
from pathlib import Path
import importlib.util
import struct


spec = importlib.util.spec_from_file_location('linked_hidden_calls',
                                             Path(__file__).with_name('lookup-hidden-linked-signatures.py'))
L = importlib.util.module_from_spec(spec)
spec.loader.exec_module(L)
require = L._require


APIS = {'long': 'reference-long', 'typed': 'reference-typed', 'spread': 'spread'}


def review_group(io, family, namespace, carrier, support, table, sorts):
    """Check the original per-template slot IDs against the shared final type table."""
    require(family in APIS, 'Unsupported MH family')
    path = Path(__file__).with_name('derived-lambdaform-'+APIS[family]+'-integration-source.py')
    api = io.load('review_lookup_flow_'+family, path)
    proof = io.read(namespace['definition_source'])
    require(proof['schema'] == api.F.SCHEMA and proof['flow_family'] == family
            and proof['target_build'] == namespace['parent'] != proof['parent_build']
            and namespace['type_capacity'] <= len(sorts) == table['type_capacity'],
            'Each local declaration must retain its own origin and fit the final type domain')
    inner = api._review_sites if family == 'long' else api.review_sites
    checked, inverse = api.H.project(inner, [
        ("len(sorts)==bspc['type_capacity']==namespace['type_capacity']",
         "len(sorts)==bspc['type_capacity']==BATCH_TYPE_CAPACITY")],
        dict(BATCH_TYPE_CAPACITY=table['type_capacity']))
    if family == 'long':
        checked, wrapper = api.H.project(api.review_sites, [], dict(_review_sites=checked))
        inverse = dict(inner_capacity=inverse, whole_long_sort_wrapper=wrapper, canonical_long_sort_guard_retained=True)
    rows = checked(proof['entry_shape'], carrier, namespace, table, sorts,
                   io.checked(support['assembly']).read_text('utf8'))
    return rows, inverse


def verify(io, image, symbols, namespace, review):
    ns = io.read(namespace)
    table = io.read(review['new_BSPC'])
    sorts = io.checked(table['type_sort_table']).read_bytes()
    groups = review['groups']
    require(review['verified'] and review['raw_MHSI'] and not review['complete_BSGN']
            and review['all_original_CP_and_PC_occurrences_checked'] and review['namespace'] == namespace
            and table['type_capacity'] == ns['type_capacity'] == review['full_batch_type_domain']
            and groups and [g['source_family'] for g in groups] == ns['source_families']
            and [r for g in groups for r in g['requests']] == review['requests'],
            'All and only the selected request groups must use the final signature table')
    records, covered = [], []
    first = len(ns['templates']) - len(groups)
    for i, group in enumerate(groups):
        g = group['group']
        local = io.read(g['namespace'])
        carrier = io.read(group['carrier'])
        support = io.read(group['support'])
        family = group['source_family']
        index = first+i
        require(g['ordinal'] == i and g['family'] == family and g['template_index'] == index
                and local['parent'] == ns['parent'] and local['templates'] == ns['templates'][:index+1]
                and local['slots'] and local['slots'] == [s for s in ns['slots'] if s['template_index'] == index]
                and local['definition_source'] == g['definition_source'] == support['source']
                and local['class_file'] == g['Classfile'] == carrier['raw_Classfile']
                and carrier['namespace'] == g['namespace'] == support['namespace']
                and group['carrier'] == support['compiler_slots'] and len(carrier['slots']) == len(local['slots']),
                'Mismatched template, original declaration or assigned slots')
        rows, _ = review_group(io, family, local, carrier, support, table, sorts)
        expected = {(r['caller'], r['CP']): r for r in rows}
        require(rows == group['requests'] and len(expected) == len(rows),
                'Raw requests must exactly replay the original calls')
        for slot, compiled in zip(local['slots'], carrier['slots'], strict=True):
            cid = slot['type_id']
            covered.append(cid)
            require(cid == compiled['definition']['runtime_type_id'] and compiled['call_sites'],
                    'Each assigned type requires its own source-bound calls')
            for site in compiled['call_sites']:
                key = cid, site['constant']
                require(key in expected and site['caller_type_id'] == cid and
                        site['raw_parameter_type_ids'] == [4941, *site['user_parameter_type_ids']] and
                        site['occurrences'] == expected[key]['original_call_PCs'],
                        'Call target, receiver, arguments or original PCs differ')
                address = L._request(image, symbols, site['label'])
                req = expected.pop(key)
                if req['full_user_argument_ids']:
                    row = L._spread(image, address, site, req, table)
                else:
                    row = _empty(image, address, site, req, table)
                records.append(dict(row, label=site['label'], RVA=address, caller=cid, CP=site['constant'],
                                    family=family, original_call_PCs=site['occurrences']))
        require(not expected, 'Missing raw call')
    require(covered == [s['type_id'] for s in ns['slots']] and len(set(covered)) == len(covered)
            and len({r['label'] for r in records}) == len(records) == len({r['RVA'] for r in records}),
            'Every caller and linked request address must be distinct')
    return records


def _empty(image, address, site, request, table):
    require(request['request_ABI'] == 'MHSI64/1' and not request['complete_BSGN']
            and request['mode'] == site['mode'] == 2 and site['user_argument_count'] == 0
            and site['user_parameter_type_ids'] == request['full_user_argument_ids'] == []
            and site['return_type_id'] == request['result']
            and struct.unpack('<8I4Q', image.at(address, 64)) ==
                (0x4953484D, 1, 64, 2, 0, request['result'], request['caller'], request['CP'],
                 0, table['source_epoch'], table['namespace_token'], 0),
            'A zero-argument request must have an exact header and a null vector')
    return dict(request_ABI='MHSI64/1', return_type=request['result'], user_count=0, vector_RVA=None)
