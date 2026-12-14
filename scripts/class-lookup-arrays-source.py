"""Build the immutable component -> array ID index for Class.forName.

Only the original type universe contributes edges. The running assembly resolves
a leaf in its loader domain before following these edges. No Class object, heap
root, initializer, or generated proxy name is added here.
"""
from collections import Counter
import json
import re
import struct
import zipfile


LOADERS = ('bootstrap', 'platform', 'vanilla-application')
NO_TYPE = 0xffffffff
PRIMITIVE = {
    'Z': ('Boolean', 'I32'), 'B': ('Byte', 'I32'), 'C': ('Char', 'I32'),
    'S': ('Short', 'I32'), 'I': ('Int', 'I32'), 'J': ('Long', 'I64'),
    'F': ('Float', 'F32'), 'D': ('Double', 'F64'),
}


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def unique(rows, field, capacity):
    result = {}
    for row in rows:
        key = row[field]
        require(type(key) is int and 0 <= key < capacity and key not in result,
                'Invalid or duplicate source ID')
        result[key] = row
    return result


def index(capacity, modules, arrays, types, mirrors, classes):
    """Validate every edge, including nested arrays and known unprovided types."""
    require(type(capacity) is int and 0 < capacity <= 0x100000, 'Invalid type capacity')
    require(types.keys() == mirrors.keys(), 'Runtime and Class inventories differ')
    require({i for i, t in types.items() if t['kind'] == 3} == arrays.keys() & types.keys(),
            'Runtime array inventory differs')
    require(not arrays.keys() & classes.keys(), 'Array and ordinary class IDs overlap')
    links = [NO_TYPE] * capacity
    unavailable = []
    counts = Counter()
    names = set()
    for uid, row in arrays.items():
        descriptor, loader = row['descriptor'], row['defining_loader']
        rank = len(descriptor) - len(descriptor.lstrip('['))
        leaf = descriptor[rank:]
        require(0 < rank <= 255 and loader in LOADERS and
                (leaf in PRIMITIVE or re.fullmatch(r'L[^.;\[]+;', leaf)),
                'Invalid array descriptor or defining loader')
        key = (loader, descriptor)
        require(key not in names, 'Duplicate array identity')
        names.add(key)
        if rank == 1 and leaf in PRIMITIVE:
            kind, stack = PRIMITIVE[leaf]
            require(loader == 'bootstrap' and row['component'] == stack
                    and row['stack_type'] == {'Array': kind}, 'Wrong primitive representation')
        else:
            require(row['stack_type'] == {'MetadataReference': uid},
                    'Wrong array verifier identity')
        if uid not in types:
            require(leaf not in PRIMITIVE, 'Missing primitive array')
            unavailable.append(uid)
            continue
        rt, mirror = types[uid], mirrors[uid]
        component = rt['parent_component']
        require(rt['name'] == descriptor and rt['defining_loader'] == loader and
                type(component) is int and component in types and component != uid and
                mirror['component'] == component and links[component] == NO_TYPE,
                'Array name, component, or inverse identity differs')
        base, parent = types[component], mirrors[component]
        domain, slot = mirror['loader'], mirror['module']
        require(domain == LOADERS.index(loader) == parent['loader'] and
                base['defining_loader'] == loader and slot == parent['module'] and
                0 <= slot < len(modules) and modules[slot]['loader'] == domain,
                'Array loader or module differs from its component')
        if rank > 1:
            require(component in arrays and base['kind'] == 3 and
                    arrays[component]['descriptor'] == descriptor[1:] and
                    row['component'] == arrays[component]['stack_type'],
                    'Nested array has the wrong component')
        elif leaf in PRIMITIVE:
            require(base['kind'] == 0 and base['name'] == leaf,
                    'Primitive component differs')
        else:
            original = classes.get(component)
            require(original and base['kind'] in (1, 2) and
                    original['name'] == base['name'] == leaf[1:-1] and
                    original['origin']['loader'] == loader and
                    original['origin']['sha256'] == base['source_sha256'] and
                    row['component'] == {'LinkedObject': component},
                    'Reference component does not match the original class')
        links[component] = uid
        counts[loader] += 1
    return dict(capacity=capacity, links=links, provided=dict(counts),
                unavailable=sorted(unavailable))


def catalogue(summary, source_classes, checked):
    literals = summary['class_literals']
    require(tuple(literals['loader_keys']) == LOADERS, 'Unknown loader catalogue')
    capacity = literals['type_capacity']
    require(type(capacity) is int and 0 < capacity <= 0x100000, 'Invalid type capacity')

    def rows(ref, field):
        with zipfile.ZipFile(checked(ref)) as archive, archive.open('types.jsonl') as stream:
            return unique(map(json.loads, stream), field, capacity)

    with checked(summary['array_types']).open(encoding='utf8') as stream:
        arrays = unique(map(json.loads, stream), 'id', capacity)
    with checked(source_classes).open(encoding='utf8') as stream:
        classes = unique(map(json.loads, stream), 'id', capacity)
    types = rows(summary['runtime_metadata']['index'], 'id')
    mirrors = rows(literals['index'], 'type_id')
    return index(capacity, literals['modules'], arrays, types, mirrors, classes)


def words(model):
    capacity, links = model['capacity'], model['links']
    require(0 < capacity <= 0x100000 and len(links) == capacity and
            all(t == NO_TYPE or 0 <= t < capacity for t in links), 'Invalid index extent')
    return [capacity, *links]


def packed(model):
    data = words(model)
    return struct.pack('<' + str(len(data)) + 'I', *data)


def render(model):
    data = words(model)
    lines = ['.const', 'ALIGN 4', 'PUBLIC boom_class_lookup_array_next',
             'boom_class_lookup_array_next LABEL DWORD']
    for pos in range(0, len(data), 12):
        lines.append(' DWORD ' + ','.join(map(str, data[pos:pos + 12])))
    return '\n'.join(lines) + '\n'


def integrate(previous, old_kernel, kernel, model):
    """Replace the one loader routine. Preserve the exact existing loader directories."""
    require(previous.count(old_kernel) == 1 and previous.endswith('\nEND\n') and
            'boom_class_lookup_array_next' not in previous and
            'jfn_lookup_builtin_name PROC PRIVATE FRAME\n' in kernel,
            'Unexpected builtin class lookup source')
    return previous[:-4].replace(old_kernel, kernel, 1) + render(model) + 'END\n'
