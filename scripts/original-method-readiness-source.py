"""Promote proven original Java entries in an existing immutable MHCT directory.

This is a build-time projection, not a loader or a Java implementation. The
caller separately qualifies original Class/Code and assembles the supplied
procedures. Constructors and class initializers keep their existing protocols.
All other rows, the complete original assembly prefix and caller-owned inputs
are preserved. A recorded inverse checks both source digests before restoring.
"""
import copy
import hashlib
import importlib.util
from pathlib import Path
import re


def load(name):
    spec = importlib.util.spec_from_file_location('original_readiness_' + name,
        Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


M = load('method-handle-call-target-source')
A = load('assembly-symbol-inventory-source')
need = M.require
HEX = re.compile(r'[0-9a-f]{64}')
FLOAT_PAIR_CTOR = re.compile(r'\(FF(?:\[+(?:[ZBCSIJFD])|\[*L[^;.\[()]+;)\)V')
FLOAT_CONVERSION = ('java/lang/Float', 'floatValue', '()F')
KEYS = ('schema', 'ABI', 'pool_bytes', 'row_bytes', 'source_epoch',
        'namespace_token', 'original_method_capacity', 'original_Class_count')


def sha(text):
    return hashlib.sha256(text.encode('utf8')).hexdigest()


def counts(rows):
    return {name: sum(row[3] == state for row in rows)
            for name, state in (('ready', 1), ('pending', 2), ('gap', 0))}


def validated_prefix(previous, model):
    """Check the entire current owner, including batches that keep it unchanged."""
    need(isinstance(previous, str) and '\r' not in previous
         and previous.count('.const\n') == 1, 'Complete LF call-target owner required')
    canonical, _ = M.render(model)
    prefix, data = previous.split('.const\n', 1)
    need('.const\n' + data == canonical[canonical.index('.const\n'):],
         'Every existing call-target row must match its current model')
    need(not A.inventory(previous)['missing'], 'Existing imports must be complete')
    return prefix


def required_classes(requests, states):
    """Return the missing declaring classes for an original Code selection.

    Virtual targets can enter the batch without any instruction that triggers
    their class initializer. Ask the normal selector for their states before
    projecting call targets. This does not mark a method or class ready.
    """
    existing = {}
    for state in states:
        cid = state['class_id']
        need(type(cid) is int and cid >= 0 and cid not in existing, 'Invalid or duplicate Class state')
        existing[cid] = state['source_sha256']
    owners, methods = {}, set()
    for row in requests:
        uid, cid, digest = row['method_id'], row['class_id'], row['class_sha256']
        need(type(uid) is int and uid >= 0 and uid not in methods, 'Invalid or repeated original method')
        need(type(cid) is int and cid >= 0 and isinstance(digest, str) and HEX.fullmatch(digest),
             'Invalid original declaring Class')
        need(owners.setdefault(cid, digest) == digest and existing.get(cid, digest) == digest,
             'Declaring Class differs from original Code')
        methods.add(uid)
    return sorted(owners.keys() - existing.keys())


def retain_constructor_targets(previous, model, selection, requests):
    """Check retained constructor and wrapper bindings for an entire factory batch.

    Constructor entry points use their own protocol. Only the unboxing methods
    belong in the ordinary call-target directory. Verify the directory once and
    reuse it unchanged, even when several factories share the same wrapper.
    """
    need(requests and not selection['dispatch_rows_pruned'], 'Complete constructor batch required')
    functions = selection['selected_function_sha256']
    targets, labels = {}, set()
    for request in requests:
        need(request['verified'] and request['factory_only'] and not request['dispatch_rows_pruned']
             and not request['original_method_roots'] and not request['compiler_requests']
             and not request['factories_installed'] and not request['linked'] and not request['executed'],
             'Expected an uninstalled factory without new original Code')
        names = request['factory_labels']
        need(len(names) == 1 and names[0] and names[0] not in labels, 'Repeated or missing factory')
        labels.add(names[0])
        binding = request['binding']
        descriptor = binding['original_member']['descriptor']
        float_pair = FLOAT_PAIR_CTOR.fullmatch(descriptor) is not None
        if float_pair:
            # Both arguments call the same original method. The directory
            # retains one target even though the adapter emits two calls.
            need('constructor_unbox' in binding and 'constructor_unboxes' not in binding,
                 'Expected exactly one shared Float conversion')
        entries = [binding]
        if 'constructor_unbox' in binding:
            entries.append(binding['constructor_unbox'])
        if 'constructor_unboxes' in binding:
            wrappers = binding['constructor_unboxes']
            args = re.findall(r'\[+(?:L[^;]+;|[ZBCSIJFD])|L[^;]+;|[ZI]', descriptor)
            need(len(entries) == 1 and isinstance(wrappers, list) and len(wrappers) == 2
                 and len(args) == 3 and args.count('Z') == args.count('I') == 1
                 and descriptor == '(' + ''.join(args) + ')V'
                 and [r['original_member']['descriptor'] for r in wrappers] ==
                     ['()' + t for t in args if t in ('Z', 'I')],
                 'Wrong constructor wrapper order or argument types')
            entries.extend(wrappers)
        need([entry['original_member']['method'] for entry in entries] == request['retained_implementation_ids'],
             'Different retained targets')
        for index, entry in enumerate(entries):
            member = entry['original_member']
            uid, cid = member['method'], member['class_id']
            need(type(uid) is int and 0 <= uid < model['original_method_capacity']
                 and type(cid) is int and 0 <= cid < model['original_Class_count']
                 and type(member['access']) is int and not member['access'] & 0x508,
                 'Expected concrete original instance methods')
            if float_pair:
                need(member['access'] & 7 == 1, 'Expected public Float pair targets')
            if index == 0:
                need(member['name'] == '<init>' and member['descriptor'].endswith(')V'),
                     'Expected a constructor entry')
            else:
                allowed = (FLOAT_CONVERSION,) if float_pair else (
                    ('java/lang/Integer', 'intValue', '()I'), ('java/lang/Boolean', 'booleanValue', '()Z'))
                need((member['owner'], member['name'], member['descriptor']) in allowed
                    and member['loader'] == 'bootstrap' and member['source_id'] == 'jdk:java.base',
                    'Expected an original wrapper conversion')
            fact = dict(class_id=cid, name=member['name'], descriptor=member['descriptor'],
                        source_sha256=member['class_sha256'], code_sha256=member['code_sha256'])
            need(selection['selected_methods'].get(str(uid)) == entry['selected'] == fact
                 and targets.setdefault(uid, member) == member, 'Different retained member identity')
            for suffix, key in (('', 'entry_sha256'), ('_body', 'body_sha256')):
                name = f'boom_m{uid}{suffix}'
                need(HEX.fullmatch(entry[key]) and functions.get(name) == entry[key],
                     'Changed retained method procedure')
    validated_prefix(previous, model)
    ordinary = {uid for uid, member in targets.items() if member['name'] != '<init>'}
    seen = set()
    for row in model['rows']:
        uid = row[0]
        if uid in targets:
            member = targets[uid]
            need(uid in ordinary and uid not in seen and row == [
                uid, member['class_id'], member['access'] & 0x1dff, 1, f'boom_m{uid}', None],
                'Missing or different ready wrapper entry')
            seen.add(uid)
    need(seen == ordinary, 'Wrapper missing from call-target directory')
    return dict(factory_labels=sorted(labels), constructors=sorted(targets.keys() - ordinary),
                wrappers=sorted(ordinary), promoted=[], assembly_sha256=sha(previous))


def project(previous, model, selection, originals, procedures):
    """Bind ordinary original method facts to exact selected entry/body hashes.

    ``originals`` are independently replay-qualified Class/Code facts; no
    synthetic, generated or transformed method is admitted by this API.
    ``procedures`` contains the complete LF entry/body texts to be assembled.
    A selection or a symbol declaration alone is never sufficient.
    """
    prefix = validated_prefix(previous, model)
    need(isinstance(originals, list) and originals, 'Nonempty original Code cohort required')
    need(isinstance(procedures, dict), 'Explicit complete original procedures required')
    selected = selection['selected_methods']
    functions = selection['selected_function_sha256']
    classes = {row['class_id'] for row in selection['selected_classes']}
    need(len(classes) == len(selection['selected_classes']), 'Unique selected Class states required')
    wanted, expected = {}, set()
    for original in originals:
        uid, cid = original['UID'], original['Class']
        need(type(uid) is int and 0 <= uid < model['original_method_capacity']
             and type(cid) is int and 0 <= cid < model['original_Class_count']
             and uid not in wanted, 'Unique bounded original UID/Class cohort required')
        need(original['name'] not in ('<init>', '<clinit>')
             and type(original['access']) is int and 0 <= original['access'] <= 0xffff
             and original['access'] & 0x500 == 0,
             'Only ordinary nonnative nonabstract Java Code can enter MHCT')
        need(all(isinstance(original[key], str) and HEX.fullmatch(original[key])
                 for key in ('Class_SHA256', 'Code_SHA256')), 'Original Class/Code digests required')
        need(not any(original.get(key) for key in ('generated', 'transformed', 'synthetic_origin')),
             'Untransformed original Code facts required')
        fact = dict(class_id=cid, name=original['name'], descriptor=original['descriptor'],
                    source_sha256=original['Class_SHA256'], code_sha256=original['Code_SHA256'])
        need(selected.get(str(uid)) == fact and cid in classes,
             'Selected Class and complete original Code identity must match')
        for name in ('boom_m' + str(uid), 'boom_m' + str(uid) + '_body'):
            body = procedures.get(name)
            need(isinstance(body, str) and '\r' not in body
                 and re.match(re.escape(name) + r' PROC(?: FRAME)?\n', body)
                 and body.endswith(name + ' ENDP\n')
                 and len(re.findall(r'(?m)^\w+ PROC\b', body)) == 1,
                 'Complete exact original entry/body procedure required')
            need(isinstance(functions.get(name), str) and HEX.fullmatch(functions[name])
                 and functions[name] == sha(body), 'Procedure differs from selected Code hash')
            expected.add(name)
        wanted[uid] = original
    need(set(procedures) == expected, 'Procedure cohort must exactly cover original entry/body pairs')
    rows, promoted = copy.deepcopy(model['rows']), []
    for index, row in enumerate(rows):
        original = wanted.get(row[0])
        if original is None:
            continue
        need(row[1] == original['Class'] and row[2] == original['access'] & 0x1dff
             and row[3] in (0, 2), 'Only matching unready ordinary rows can be promoted')
        before = list(row)
        row[3:] = [1, 'boom_m' + str(row[0]), None]
        promoted.append(dict(index=index, UID=row[0], old_row=before, new_row=list(row)))
    need(len(promoted) == len(wanted), 'Every requested original method needs an existing row')
    current = {key: copy.deepcopy(model[key]) for key in KEYS}
    current.update(rows=rows, row_counts=counts(rows))
    rendered, _ = M.render(current)
    candidate = prefix + rendered[rendered.index('.const\n'):]
    imports = A.inventory(candidate)['missing']
    need(set(imports) <= {'boom_m' + str(uid) for uid in wanted},
         'Readiness must not invent unrelated dependencies')
    extra = ''.join('EXTERN ' + name + ':PROC\n' for name in imports)
    candidate = extra + candidate
    need(not A.inventory(candidate)['missing'], 'Projected imports must be complete')
    proof = dict(verified=True, Source_only=True, promoted=promoted,
                 added_imports=extra, prefix=prefix,
                 old_row_counts=copy.deepcopy(model['row_counts']), row_counts=current['row_counts'],
                 previous_SHA256=sha(previous), candidate_SHA256=sha(candidate),
                 all_unpromoted_rows_and_prefix_exact=True, Java_Code_supplied=False,
                 actual_graph_installed=False, full_game_ready=False)
    need(restore(candidate, current, proof) == previous, 'Complete source inverse differs')
    return candidate, current, proof


def restore(candidate, model, proof):
    """Reject a changed result/model before restoring the full original owner."""
    need(sha(candidate) == proof['candidate_SHA256'], 'Readiness inverse result digest differs')
    rendered, _ = M.render(model)
    expected = proof['added_imports'] + proof['prefix'] + rendered[rendered.index('.const\n'):]
    need(candidate == expected, 'Readiness inverse model or assembly prefix differs')
    previous = copy.deepcopy(model)
    seen = set()
    for edit in proof['promoted']:
        index = edit['index']
        need(type(index) is int and 0 <= index < len(previous['rows']) and index not in seen
             and previous['rows'][index] == edit['new_row'], 'Readiness inverse row differs')
        seen.add(index)
        previous['rows'][index] = copy.deepcopy(edit['old_row'])
    previous['row_counts'] = counts(previous['rows'])
    need(previous['row_counts'] == proof['old_row_counts'], 'Readiness inverse counts differ')
    rendered, _ = M.render(previous)
    result = proof['prefix'] + rendered[rendered.index('.const\n'):]
    need(sha(result) == proof['previous_SHA256'], 'Readiness inverse original digest differs')
    return result
