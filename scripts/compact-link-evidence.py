"""Check COFF relocation evidence in memory and retain small per-object reports.

All symbols remain live until the last object and the retained definitions
have been visited. A digest is recorded only after every address is checked.
The caller is responsible for matching the PE and each source object.
"""
from hashlib import sha256
import json
from struct import Struct


def require(ok, detail):
    if not ok:
        raise ValueError(detail)


def summarize(material):
    """Keep section and unwind counts while discarding long symbol and frame lists."""
    sections = material['sections']
    frames = material['runtime_functions']
    relocations = 0
    for section in sections:
        if section.get('section') == '.bss':
            zero = section.get('initial_BSS', {})
            sizes = [zero.get(k) for k in ('file_backed_zero_bytes', 'loader_zero_fill_bytes')]
            require(all(type(n) is int and n >= 0 for n in sizes)
                    and sum(sizes) == zero.get('bytes') and sum(sizes) > 0
                    and 'relocations' not in section, 'Incomplete zero-initialized section')
        else:
            count = section.get('relocations')
            require(section.get('all_bytes_and_named_targets_exact') is True
                    and type(count) is int and count >= 0, 'Incomplete section evidence')
            relocations += count
    require(material['verified'] and material['role']
            and material['all_source_bound_COFF_sections_bytes_relocations_initial_BSS_and_unwind_materialized']
            and material['relocation_count'] == relocations
            and material['runtime_function_count'] == len(frames), 'Incomplete PE component evidence')
    result = dict(material)
    # Use a stable encoding for the two lists that can contain millions of entries.
    for name in ('runtime_functions', 'external_symbols'):
        items = result.pop(name)
        digest = sha256()
        for item in items:
            digest.update(json.dumps(item, ensure_ascii=True, separators=(',', ':')).encode('ascii'))
            digest.update(b'\n')
        result[name + '_sha256'] = digest.hexdigest()
        if name == 'external_symbols':
            result['external_symbol_count'] = len(items)
    return result


_PAIR = Struct('<II')


def resolve(known, pending, spans):
    """Match every deferred reference, including repeats, in producer order.

    spans lists (role, count) for each materialized object and any separately
    registered anchors. Include zero-count roles to preserve the object inventory.
    """
    require(spans, 'Missing component inventory')
    offset, reports = 0, {}
    for role, count in spans:
        require(isinstance(role, str) and role and role not in reports
                and type(count) is int and 0 <= count <= len(pending) - offset,
                'Invalid role or deferred reference count')
        digest = sha256()
        end = offset + count
        for i in range(offset, end):
            name, rva, owner = pending[i]
            require(owner == role and isinstance(name, str) and name
                    and type(rva) is int and 0 < rva <= 0xffffffff
                    and known.get(name) == rva, 'Unresolved or mismatched address in ' + role)
            raw = name.encode('utf8')
            digest.update(_PAIR.pack(len(raw), rva))
            digest.update(raw)
        reports[role] = dict(count=count, sha256=digest.hexdigest())
        offset = end
    require(offset == len(pending), 'Deferred references outside declared components')
    return reports


def components(changes, previous, objects, *, additions=None):
    """Assign report names to incoming objects and retain all unchanged slots.

    A source recipe may have the same role as an older installed object.
    An explicit new name is valid only for an addition. Replacements must
    refer to the exact previous object for their role.
    """
    aliases = additions or {}
    result = {}
    for unit in changes:
        name = unit['role']
        old = unit.get('previous')
        if old is None:
            role = aliases.get(name, name)
            require(role not in previous and unit['object'] not in previous.values(),
                    'New component collides with a retained object')
        else:
            require(name not in aliases and previous.get(name) == old and old not in objects,
                    'Wrong or retained predecessor')
            role = name
        require(role and role not in result, 'Repeated component name')
        result[role] = unit if role == name else dict(unit, role=role, source_role=name)
    require(set(aliases) <= {u['role'] for u in changes} and len(result) == len(changes)
            and len({u['role'] for u in changes}) == len(changes), 'Unknown alias or duplicate change')
    for role, obj in previous.items():
        result.setdefault(role, dict(role=role, object=obj))
    require(len({u['object']['path'].casefold() for u in result.values()}) == len(result)
            and all(objects.count(u['object']) == 1 for u in result.values()),
            'Missing or duplicated component object')
    return result
