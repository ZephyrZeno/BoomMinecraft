"""Bind observed static MethodHandle target gaps to original compiler roots.

Callers supply pinned observations and the current MHCT view. This source-only
adapter rechecks both original methods and the exact linkToStatic instruction;
it does not decode a native stack, prove a stop's cause, grant access, emit
replacement Code, or promote an unready call-target row.
"""
import hashlib
import importlib.util
from pathlib import Path


def load(name):
    spec = importlib.util.spec_from_file_location(
        'static_handle_frontier_' + name.replace('-', '_'),
        Path(__file__).with_name(name + '.py'))
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


I = load('verify-translation-ir')
P = load('plan-protocol-expansion')
M = load('method-handle-call-target-source')
need = M.require
CONTROL = 'Ljava/lang/invoke/MemberName;'


def basic(descriptor):
    if descriptor.startswith(('L', '[')):
        return 'Ljava/lang/Object;'
    return 'I' if descriptor in ('Z', 'B', 'C', 'S') else descriptor


def discover(observed_sites, directory, selection, classes, read_class):
    """Return exact ordinary Java roots without interpreting them as executed.

    An observed site contains caller_UID, PC, target_UID, target_Class,
    raw_argument_count and user_argument_count. Its process/image ownership and
    native-frame attribution remain explicit prerequisites of the caller.
    Repeated observations of one target retain every site but one compiler root.
    """
    need(isinstance(observed_sites, list) and 1 <= len(observed_sites) <= 4096,
         'Bounded nonempty observed static-target sites required')
    need([row['id'] for row in classes] == list(range(len(classes))),
         'Complete dense original Class catalogue required')
    M.render(directory)  # Includes sorted identity, state, pointer and count checks.
    need(directory['original_Class_count'] >= len(classes),
         'Current call-target Class capacity is smaller than the original catalogue')
    owners = {}
    for cls in classes:
        for slot, uid in enumerate(cls['method_ids']):
            need(type(uid) is int and 0 <= uid < directory['original_method_capacity']
                 and uid not in owners, 'Unique bounded original method ownership required')
            owners[uid] = cls, slot
    rows = {row[0]: row for row in directory['rows']}
    parsed, roots, sites = {}, {}, []

    def original(uid):
        need(type(uid) is int and uid in owners, 'Observed method is outside original ownership')
        cls, slot = owners[uid]
        need(not cls['origin'].get('generated') and not cls['origin'].get('transformed')
             and cls['origin']['loader'] in ('bootstrap', 'platform', 'vanilla-application'),
             'Untransformed original Class required')
        if cls['id'] not in parsed:
            blob = read_class(cls)
            need(isinstance(blob, bytes) and len(blob) >= 8
                 and int.from_bytes(blob[6:8], 'big') == cls['origin']['java_class_major']
                 and hashlib.sha256(blob).hexdigest() == cls['origin']['sha256'],
                 'Pinned original Class digest differs')
            raw = I.Source(blob)
            need((raw.name, raw.access, raw.parent, raw.interfaces, len(raw.methods)) ==
                 (cls['name'], cls['access'], cls['superclass'], cls['interfaces'], len(cls['method_ids'])),
                 'Complete original Class identity differs')
            parsed[cls['id']] = raw
        raw = parsed[cls['id']]
        method = raw.methods[slot]
        code = raw.code(method)
        need(code is not None and method['access'] & 0x500 == 0,
             'Observed target/caller needs original Java Code')
        digest = hashlib.sha256(code['bytes']).hexdigest()
        fact = dict(class_id=cls['id'], name=method['name'], descriptor=method['descriptor'],
                    source_sha256=cls['origin']['sha256'], code_sha256=digest)
        return cls, raw, method, code, fact

    for site in observed_sites:
        need(isinstance(site, dict) and all(type(site.get(key)) is int and site[key] >= 0
             for key in ('caller_UID', 'PC', 'target_UID', 'target_Class',
                         'raw_argument_count', 'user_argument_count')),
             'Exact nonnegative observed identities/counts required')
        caller, raw, method, code, caller_fact = original(site['caller_UID'])
        need(selection['selected_methods'].get(str(site['caller_UID'])) == caller_fact,
             'Original calling Code must be selected with its complete identity')
        instruction = next((op for op in I.stream(code['bytes']) if op['pc'] == site['PC']), None)
        need(instruction is not None and instruction['opcode'] == 184
             and isinstance(instruction['operand'], dict)
             and type(instruction['operand'].get('Constant')) is int,
             'Observed PC must name an original invokestatic instruction')
        constant = instruction['operand']['Constant']
        member = raw.member(constant)
        need(member['owner'] == 'java/lang/invoke/MethodHandle'
             and member['name'] == 'linkToStatic' and member['interface'] is False,
             'Exact original MethodHandle.linkToStatic CP member required')
        arguments, result = P.signature(member['descriptor'])
        need(arguments and arguments[-1] == CONTROL
             and len(arguments) == site['raw_argument_count']
             and len(arguments) == site['user_argument_count'] + 1,
             'Full raw signature must retain its trailing MemberName control')
        target, _, declaration, body, fact = original(site['target_UID'])
        need(target['id'] == site['target_Class'] and declaration['access'] & 8
             and declaration['name'] not in ('<init>', '<clinit>'),
             'Observed target must be its original ordinary static Java method')
        row = rows.get(site['target_UID'])
        need(row is not None and row[:3] == [site['target_UID'], target['id'], declaration['access'] & 0x1dff]
             and row[3] in (0, 2), 'Only matching unready current call-target rows are frontiers')
        need(str(site['target_UID']) not in selection['selected_methods'],
             'Already selected target requires diagnosis outside this root-intake path')
        target_arguments, target_result = P.signature(declaration['descriptor'])
        need([basic(arg) for arg in arguments[:-1]] == [basic(arg) for arg in target_arguments]
             and basic(result) == basic(target_result),
             'Original basic static target signature differs from its call site')
        root = dict(UID=site['target_UID'], Class=target['id'], loader=target['origin']['loader'],
                    owner=target['name'], name=declaration['name'], descriptor=declaration['descriptor'],
                    access=declaration['access'], original_Class_SHA256=target['origin']['sha256'],
                    Code_SHA256=fact['code_sha256'], Code_bytes=len(body['bytes']))
        need(site['target_UID'] not in roots or roots[site['target_UID']] == root,
             'Conflicting repeated original target facts')
        roots[site['target_UID']] = root
        sites.append(dict(site, caller_original=caller_fact, constant=constant,
                          original_CP_member=member, current_target_row=list(row)))
    return dict(verified=True, Source_only=True, original_method_roots=[roots[uid] for uid in sorted(roots)],
                original_sites=sites, new_native_implementations=0, new_Java_IDs=0,
                native_observation_attribution_checked_by_this_helper=False,
                access_or_runtime_target_admission=False, actual_graph_installed=False,
                Native_executed=False, full_game_ready=False)
