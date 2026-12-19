"""Rebuild an observed interface getter route including generated receivers and repeated invokes."""
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path


def _load(name):
    spec = spec_from_file_location('interface_getters_' + name, Path(__file__).with_name(name + '.py'))
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


DISPATCH = _load('original-dispatch-batch')
LINK = _load('original-initializer-dispatch')
READ = _load('original-int-getter-linked')
GROUP = _load('original-getter-group-linked')
require = GROUP.require


def project(sources, selection, stop, request, prefix, namespace):
    """Recover every use of the observed interface constant in the original caller."""
    location = stop['context_location']
    host, op = location['original'], location['operation']
    context = stop['original_Context']
    uid, owner, target = host['UID'], host['ClassID'], stop['target']['UID']
    require(stop['verified'] and request['verified'] and not request['calls']
            and not selection['dispatch_rows_pruned'] and not request['dispatch_rows_pruned']
            and request['observed_getter'] == target and request['getter_sources'] and op['opcode'] == 185
            and (uid, op['pc']) == (context['UID'], context['PC']),
            'Expected a traced interface invocation of a field reader')
    cp = op['operand']['Interface']['constant']
    label = f'boom_batch_call_{owner}_{cp}_185'
    site = selection['selected_dispatch_sites'][label]
    key = str(site['table'])
    original = selection['selected_dispatch_tables'][key]
    cls = sources.classes[owner]
    raw = sources.raw(cls)
    md = raw.methods[cls['method_ids'].index(uid)]
    body = raw.code(md)['bytes']
    selected = selection['selected_methods'][str(uid)]
    require(selected['class_id'] == owner == site['caller_class']
            and selected['source_sha256'] == cls['origin']['sha256'] == host['origin']['sha256']
            and sha256(body).hexdigest() == selected['code_sha256'] == host['Code_SHA256']
            and raw.member(cp) == location['member'] and location['member']['interface']
            and site['class_sha256'] == host['origin']['sha256'] and uid in site['caller_methods']
            and site['constant'] == cp and site['opcode'] == 185,
            'Original interface caller or member changed')
    ops = list(READ.FIELDS.IR.stream(body))
    matches = [r for r in ops if r['opcode'] == 185 and r['operand']['Interface']['constant'] == cp]
    require(op in matches and all(r['operand']['Interface']['count'] == 1 for r in matches),
            'Expected the original no-argument invocation')
    pcs = [r['pc'] for r in matches]
    first = request['getter_sources'][0]
    expected = dict(caller=uid, PCs=pcs, label=label, table=site['table'])
    require(first['root']['UID'] == target and first['sites'] == [expected]
            and GROUP.BATCH._target(selection, label, site, stop['target']['ClassID'], 185) == target,
            'Getter does not cover the exact shared call sites')
    added, inputs = DISPATCH._new_interfaces(sources, {key: original}, {label: site}, prefix, namespace)
    tables = DISPATCH._extended_tables({key: original}, added)
    require(not any(row['target'] in request['direct_method_ids'] for row in added.get(key, [])),
            'Generated target aliases an original field reader')
    calls = [dict(caller=uid, PC=r['pc'], end_PC=r['next'], label=label, table=site['table'],
                  incoming=True, outgoing=False) for r in matches]
    return dict(calls=calls, sites={label: site}, tables=tables, original_table=original,
                host=dict(UID=uid, emitted_PCs=[r['pc'] for r in ops]),
                generated_rows=added.get(key, []), inputs=inputs, execution_inferred=False)


def verify(image, symbols, plan, caller_assembly, material, assembly, methods, fields, entries, stop, request):
    """Check the retained caller, the new entries and every row of the runtime table together."""
    require(material['verified'] and not plan['execution_inferred'], 'Unverified getter object')
    calls = READ.STEPS.verify(image, symbols, dict(runtime_functions=image.frames),
                              plan['host'], caller_assembly, plan['calls'])
    adapters = LINK.ADAPTERS.verify(image, symbols, [dict(c, opcode=185,
                                   constant=plan['sites'][c['label']]['constant']) for c in calls], plan['sites'])
    dispatch = LINK.ENTRIES.TABLES.verify_linked(image, symbols, plan['tables'], plan['sites'])
    frames = {lo: hi for lo, hi, _ in material['runtime_functions']}
    require(len(frames) == len(material['runtime_functions'])
            and set(fields) == {str(m['UID']) for m in methods}, 'Ambiguous frame or field set')
    readers = {}
    for method in methods:
        uid = method['UID']
        LINK.ENTRIES.instance_entry(image, symbols, uid, method['access'], frames)
        field = fields[str(uid)]
        reader = READ.verify(image, symbols, material, method, assembly, field)
        readers[str(uid)] = dict(plan=field, reader=reader)
    paths = dict(calls=calls, adapters=adapters, dispatch=dispatch, execution_inferred=False)
    linked = dict(verified=True, calls=paths, entries=entries, readers=readers, execution_inferred=False)
    group = GROUP.verify(stop, request, methods, plan, linked)
    return dict(linked, group=group)
