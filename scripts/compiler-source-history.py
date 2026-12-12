"""Check retained compiler sources without treating archived bytes as current.

Historical references are resolved only inside their original compiler receipt.
The current code-generation gate must still check the live checkout directly.
"""


def need(condition, message):
    if not condition:
        raise ValueError(message)


def identity(ref):
    return ref['path'].casefold(), ref['digest']['size'], ref['digest']['sha256']


def source_set(build):
    sources = build['library_Source']
    result = {ref['path'].casefold(): ref for ref in sources}
    need(build.get('verified') is True and len(result) == len(sources) > 0,
         'Verified compiler and unique complete source list required')
    return result


def verify(current_receipt, retained_receipts, snapshots, load, artifact):
    def checked(ref):
        need(artifact(ref['path']) == ref, 'Changed physical input: ' + ref['path'])
        return ref

    current = load(checked(current_receipt))
    current_sources = source_set(current)
    inputs = [current_receipt]
    for ref in [*current_sources.values(), current['tool']]:
        inputs.append(checked(ref))
    if current.get('original_replay_tool'):
        inputs.append(checked(current['original_replay_tool']))

    archives = {}
    for row in snapshots:
        original = row['original_pinned_source']
        snapshot = row['retained_snapshot']
        live = row['current_source']
        key = identity(original)
        need(key not in archives, 'Duplicate historical source identity')
        need(original['path'].casefold() == live['path'].casefold() and
             current_sources.get(live['path'].casefold()) == live,
             'Archive must name the exact current compiler source')
        need(original['digest'] != live['digest'] and
             snapshot['path'].casefold() != original['path'].casefold() and
             snapshot['digest'] == original['digest'],
             'Separate archived bytes must match the historical digest')
        inputs.extend([checked(snapshot), checked(live)])
        archives[key] = row

    retained = []
    used = set()
    receipt_paths = set()
    for receipt in retained_receipts:
        path = receipt['path'].casefold()
        need(path != current_receipt['path'].casefold() and path not in receipt_paths,
             'Distinct retained compiler receipts required')
        receipt_paths.add(path)
        build = load(checked(receipt))
        historical_sources = source_set(build)
        inputs.extend([receipt, checked(build['tool'])])
        if build.get('original_replay_tool'):
            inputs.append(checked(build['original_replay_tool']))
        rows = []
        for original in historical_sources.values():
            live = current_sources.get(original['path'].casefold())
            need(live is not None, 'Historical source absent from current manifest')
            if original == live:
                inputs.append(checked(original))
                continue
            key = identity(original)
            need(key in archives, 'Unarchived compiler source revision: ' + original['path'])
            row = archives[key]
            need(row['original_pinned_source'] == original,
                 'Archive must match a member of this retained receipt')
            inputs.append(checked(row['retained_snapshot']))
            rows.append(dict(original_pinned_source=original,
                             retained_snapshot=row['retained_snapshot']))
            used.add(key)
        retained.append(dict(receipt=receipt, source_count=len(historical_sources),
                             archived_sources=rows,
                             historical_sources_checked=True,
                             sources_equal_current_checkout=not rows))
        checked(receipt)
    need(retained and used == set(archives), 'All archives must serve a retained receipt')
    unique = {}
    for ref in inputs:
        path = ref['path'].casefold()
        need(path not in unique or unique[path] == ref,
             'Different current digests cannot share a readable input path')
        unique[path] = ref
    for ref in unique.values():
        checked(ref)
    return dict(verified=True, current_compiler=current_receipt,
                current_source_count=len(current_sources), retained_compilers=retained,
                unique_archived_sources=len(archives),
                archived_source_references=sum(len(row['archived_sources']) for row in retained),
                current_compiler_requires_live_sources=True,
                historical_receipts_modified=False,
                current_compiler_equivalence_for_retained_Code_claimed=False,
                inputs=list(unique.values()))
