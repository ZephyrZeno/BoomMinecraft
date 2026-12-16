"""Select original JAR interfaces from one reserved application proxy.

This is a build step. Reuse the compiler's class-file references and the exact
parent-first directory used by namespace reservation. The loader still needs
to qualify the resulting entries against its actual archive before appending.
"""
import importlib.util
from pathlib import Path


def _load(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


F = _load('generated-interface-archive-source')
N = _load('named-generated-class-namespace-source')
need = F.need


def collect(checked, record, members, catalogue, links):
    """Locate each direct and inherited application interface once, parents first."""
    mirror = record['class_mirror']
    raw = checked(record['class_file']).read_bytes()
    proxy = N.I.Source(raw)
    need(proxy.name == record['raw_class_name'] == members['class_name']
         and F.A.digest(raw) == record['source_sha256'] == members['Class_SHA256']
         and mirror['loader'] == members['lookup_loader'] == 2
         and mirror['module'] == members['lookup_module']
         and proxy.parent == 'java/lang/reflect/Proxy' and len(proxy.interfaces) == 1,
         'Expected one matching application proxy and member catalogue')
    resolve = N.original_resolver(catalogue)
    need(resolve(proxy.parent, 2) == mirror['superclass'], 'Wrong proxy superclass')
    files = {}
    for item in links['original_types']:
        uid = item['runtime_type_id']
        need(type(uid) is int and 0 <= uid < len(catalogue) and uid not in files,
             'Invalid or duplicate compiler type ID')
        files[uid] = item['class_file']

    root = resolve(proxy.interfaces[0], 2)
    pending, found = [root], {}
    while pending:
        uid = pending.pop()
        if uid in found:
            continue
        row = catalogue[uid]
        need(row['origin']['loader'] == 'vanilla-application' and uid in files,
             'Original application interface absent from compiler inputs')
        data = checked(files[uid]).read_bytes()
        need(F.A.digest(data) == row['origin']['sha256'], 'Interface class bytes differ')
        source = N.I.Source(data)
        need(source.name == row['name'] and source.interfaces == row['interfaces']
             and source.parent == 'java/lang/Object' and source.access == row['access'] == 0x601,
             'Interface declarations differ')
        direct = [resolve(name, 2) for name in source.interfaces]
        found[uid] = dict(uid=uid, source=row, Classfile=files[uid], interfaces=direct)
        pending.extend(direct)

    ordered, holders = F.inheritance(found.values(), root)
    # The reflective superclass contributes its own interfaces after this prefix.
    prefix = [root, *holders[root]]
    captured = members['captured_interface_holders']
    ancestors = record['type']['ancestors']
    need(all(type(i) is int and 0 <= i < len(catalogue) for i in ancestors),
         'Invalid original ancestor ID')
    expected = {i for i in ancestors if catalogue[i]['access'] & 0x200}
    need(captured[:len(prefix)] == prefix and len(captured) == len(expected) and set(captured) == expected,
         'Captured interface holder order differs')
    return ordered


def bind(entries, class_text, member_text, access_text, types):
    """Extract the matching rows for generated-interface-archive-source.qualify_extension."""
    need(entries, 'Empty interface selection')
    ordered, holders = F.inheritance(entries, entries[-1]['uid'])
    wanted = set(holders)
    tables = F.A.F
    classes = tables.table_rows(class_text, 'boom_java_class_records LABEL BYTE', 3, wanted)
    members = tables.table_rows(member_text, 'mhmm_classes LABEL BYTE', 4, wanted)
    ids = tables.dwords(member_text, 'mhmm_interface_holders LABEL DWORD',
                       'mhmm_class_method_ranges LABEL DWORD')
    aliases = tables.dwords(access_text, 'provider_access_domain_aliases LABEL DWORD', '.code')
    bound = tables.dwords(access_text, 'boom_provider_access_domain_bound LABEL DWORD', '.data?')
    selected = {}
    for row in types:
        uid = row['id']
        if uid in wanted:
            need(uid not in selected, 'Duplicate interface type row')
            selected[uid] = row
    need(set(selected) == wanted, 'Missing interface type row')
    result = []
    for entry in ordered:
        uid = entry['uid']
        row = F.A._words(members[uid].splitlines()[0])
        need(len(row) == 8, 'Bad interface member row')
        first, count = row[6:]
        need(0 <= first <= first + count <= len(ids) and ids[first:first + count] == holders[uid],
             'Interface holder span differs')
        need(uid < len(aliases) and aliases[uid] == uid and uid < len(bound) and bound[uid] == 0,
             'Interface access domain differs')
        binding = dict(holders=holders[uid], jrow=classes[uid], mrow=members[uid],
                       original_type=selected[uid], alias=aliases[uid], bound=bound[uid])
        result.append(dict(entry, binding=binding))
    return result
