"""Replay consecutive LambdaForm batches across relinks of the same namespace.

Only read the supplied immutable build and review records. A diagnostic kernel
can produce a class observation but cannot supply an installed generation.
"""
from pathlib import Path
import importlib.util


spec = importlib.util.spec_from_file_location('lookup_history_links',
                                             Path(__file__).with_name('lookup-flow-linked-source.py'))
LINK = importlib.util.module_from_spec(spec)
spec.loader.exec_module(LINK)
require = LINK.require


def parent_edge(io, build, namespace, expected_parent):
    """Return every image retaining this namespace, newest first."""
    path, seen = [], set()
    while build != expected_parent:
        digest = build['digest']['sha256']
        require(digest not in seen, 'Cycle in installed image history')
        seen.add(digest)
        row = io.read(build)
        require(row['verified'] and row['Original_Game_Main_call_preserved']
                and not row.get('diagnostic_only') and row['namespace'] == namespace
                and row.get('parent'), 'A verified normal image of the expected namespace is required')
        path.append(build)
        build = row['parent']
    require(path, 'The batch has no installed image')
    return path


def inventory(io, build, reviews, base):
    """Walk backwards to a pinned namespace without skipping an intermediate batch."""
    require(reviews, 'Expected at least one batch')
    inputs, batches, labels, callers = [], [], set(), set()
    for ref in reviews:
        review = io.read(ref)
        namespace = review['namespace']
        ns = io.read(namespace)
        binding = ns['native_capacity_binding']
        require(review['verified'] and review['raw_MHSI'] and not review['complete_BSGN']
                and review['all_original_CP_and_PC_occurrences_checked']
                and ns['parent'] == binding['actual_build'] and ns['old_namespace'] == binding['namespace'],
                'Missing raw request evidence or inconsistent namespace predecessor')
        images = parent_edge(io, build, namespace, ns['parent'])
        parent = io.read(ns['parent'])
        require(parent['verified'] and not parent.get('diagnostic_only')
                and parent['Original_Game_Main_call_preserved'] and parent['namespace'] == ns['old_namespace'],
                'The preceding image must own the exact prior namespace')
        previous = io.read(parent['namespace'])
        first = len(previous['templates'])
        groups = review['groups']
        require(groups and ns['templates'][:first] == previous['templates']
                and len(ns['templates']) == first + len(groups)
                and ns['all_slots'] == previous['all_slots'] + ns['slots']
                and ns['all_named_additions'] == previous['all_named_additions']
                and ns['all_normal_additions'] == previous['all_normal_additions'],
                'The new batch must preserve all previous type identities')
        local_labels, local_callers = [], []
        for i, group in enumerate(groups):
            carrier = io.read(group['carrier'])
            require(group['group']['template_index'] == first+i and carrier['slots'],
                    'Missing or reordered call carrier')
            inputs.append(group['carrier'])
            for slot in carrier['slots']:
                cid = slot['definition']['runtime_type_id']
                require(cid not in callers and slot['call_sites'], 'A caller may belong to only one batch')
                callers.add(cid)
                local_callers.append(cid)
                for site in slot['call_sites']:
                    label = site['label']
                    require(label and label not in labels and site['caller_type_id'] == cid,
                            'Duplicate or misattributed method handle request')
                    labels.add(label)
                    local_labels.append(label)
        require(local_callers == [slot['type_id'] for slot in ns['slots']]
                and len(local_labels) == len(review['requests']), 'Incomplete batch coverage')
        batches.append(dict(review=ref, namespace=namespace, images=images, labels=local_labels,
                            callers=local_callers, parent=ns['parent']))
        inputs.extend([*images, namespace, ref, ns['parent'], ns['old_namespace'], *review['inputs']])
        build = ns['parent']
    require(io.read(build)['namespace'] == base, 'History must end at the selected base namespace')
    return dict(batches=batches, labels=sorted(labels), base_build=build, base_namespace=base, inputs=inputs)


def verify(io, image, symbols, history, current_table):
    """Check the original bytecode and actual linked packets of every batch."""
    records, addresses = [], set()
    for batch in history['batches']:
        review = io.read(batch['review'])
        table = io.read(review['new_BSPC'])
        require(all(table[k] == current_table[k] for k in ('source_epoch', 'namespace_token', 'canonical_type_ids')),
                'Retained and current call signatures need the same canonical identities')
        rows = LINK.verify(io, image, symbols, batch['namespace'], review)
        require([r['label'] for r in rows] == batch['labels']
                and {r['caller'] for r in rows} == set(batch['callers']),
                'The linked calls must reproduce their carrier inventory')
        for row in rows:
            require(row['RVA'] not in addresses, 'Different generations share a request address')
            addresses.add(row['RVA'])
        records.extend(rows)
    require(records and sorted(r['label'] for r in records) == history['labels'],
            'Each selected symbol must be accounted for exactly once')
    return records
