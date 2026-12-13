"""Plan original method batches using installed Class state and replayed source identities.

The result scopes the next compiler request. It grants no entry point and
does not remove receiver rows. The new selection must be checked again
after resolving dependencies, before any diagnostic can be retired.
"""


def require(condition, message):
    if not condition:
        raise ValueError(message)


def _by_id(items, key):
    result = {}
    for item in items:
        number = item[key]
        require(type(number) is int and number >= 0 and number not in result, 'Missing or repeated identity')
        result[number] = item
    return result


def partition(installed, requests, replay, required):
    """Split new requests by availability of the defining Class in this image."""
    classes = _by_id(installed['selected_classes'], 'class_id')
    original = _by_id(replay, 'UID')
    roots = _by_id(requests, 'UID')
    require(roots and roots.keys() <= original.keys(), 'Every requested method must have original Code')
    require(required and set(required) <= roots.keys(), 'Expected at least one observed method')
    pending, available = {}, []
    for uid, row in original.items():
        cid = row['Class']
        require(type(cid) is int and cid >= 0 and row['Class_SHA256'] and row['Code_SHA256']
                and row['name'] not in ('<init>', '<clinit>') and not row['access'] & 0x500
                and str(uid) not in installed['selected_methods'], 'Expected a new ordinary Java method')
        if uid in roots:
            root = roots[uid]
            require((root['ClassID'], root['name'], root['descriptor'], root['origin']['sha256'], root['Code_SHA256'])
                    == (cid, row['name'], row['descriptor'], row['Class_SHA256'], row['Code_SHA256']),
                    'Original request differs from replay')
        if cid not in classes:
            pending.setdefault(cid, []).append(uid)
        else:
            require(classes[cid]['source_sha256'] == row['Class_SHA256'], 'Conflicting installed Class identity')
            available.append(uid)
    require(set(required) <= set(available), 'The observed method needs its defining Class installed first')
    accepted = [uid for uid in roots if original[uid]['Class'] in classes]
    return dict(requests=accepted, deferred_requests=[uid for uid in roots if uid not in accepted],
                available=available, missing_classes=[dict(class_id=cid, methods=uids) for cid, uids in pending.items()])


def verify_selection(installed, result, plan, replay):
    """Reject any newly pulled dependency whose class or original Code is unproven."""
    require(result['selected_classes'] == installed['selected_classes'], 'Class state changed in a method-only batch')
    old, new = installed['selected_methods'], result['selected_methods']
    require(all(new.get(k) == row for k, row in old.items()), 'An installed method changed')
    original = _by_id(replay, 'UID')
    classes = _by_id(installed['selected_classes'], 'class_id')
    added = new.keys() - old.keys()
    require({str(uid) for uid in plan['requests']} <= added <= {str(uid) for uid in plan['available']},
            'A requested method was lost or its dependencies need a new Class or replay')
    for key in added:
        row = original[int(key)]
        owner = classes.get(row['Class'])
        require(owner and owner['source_sha256'] == row['Class_SHA256']
                and new[key] == dict(class_id=row['Class'], name=row['name'], descriptor=row['descriptor'],
                                     source_sha256=row['Class_SHA256'], code_sha256=row['Code_SHA256']),
                'Selected dependency differs from original Code')
    return sorted(map(int, added))
