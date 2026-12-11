"""Join original field identities without assuming packed declaration order.

The compiler groups references before primitive storage. This build-time check
does not reorder a layout or change an offset; it checks a complete bijection
using original owner and declared field slot. Existing structural qualifiers
are extended through an exact, reversible source projection.
"""
import importlib.util
import inspect
from pathlib import Path


def inventory(own, fields, cid):
    if type(cid) is not int or cid < 0 or not isinstance(own, list) or not isinstance(fields, list):
        raise ValueError('Original owner and complete field inventories required')
    try:
        expected = [(cid, index, field['name'], field['descriptor'], field['access'])
                    for index, field in enumerate(fields) if not field['access'] & 8]
        actual = [(member['owner'], member['index'], member['name'], member['descriptor'], member['access'])
                  for member in own]
        valid = all(type(member['owner']) is int and type(member['index']) is int
                    and type(member['access']) is int for member in own)
        valid = valid and len(actual) == len(expected) == len(set(actual)) and set(actual) == set(expected)
    except (KeyError, TypeError):
        raise ValueError('Complete original field identities required') from None
    if not valid:
        raise ValueError('Packed fields must bijectively match original owner/slot/name/descriptor/access')
    return dict(verified=True, class_id=cid, original_instance_slots=[row[1] for row in expected],
                packed_instance_slots=[row[1] for row in actual],
                all_original_instance_declarations_exact=True, layout_or_offsets_modified=False)


def matches(own, fields, cid):
    inventory(own, fields, cid)
    return True


def project(qualifier):
    """Replace only either maintained qualifier's declaration-order comparison."""
    forms = [
        "len(own)==len(instance)and all((a['owner'],a['index'],a['name'],a['descriptor'],a['access'])==\n"
        "        (cid,index,b['name'],b['descriptor'],b['access'])for a,(index,b)in zip(own,instance))",
        "len(own) == len(instance) and all(\n"
        "        (a['owner'], a['index'], a['name'], a['descriptor'], a['access']) ==\n"
        "        (cid, index, b['name'], b['descriptor'], b['access'])\n"
        "        for a, (index, b) in zip(own, instance))"]
    source = inspect.getsource(qualifier)
    found = [text for text in forms if source.count(text) == 1]
    if qualifier.__name__ != 'qualify' or len(found) != 1:
        raise ValueError('Exact maintained ordinary-class field comparison required')
    spec = importlib.util.spec_from_file_location('original_field_layout_projection',
        Path(__file__).with_name('normal-lambda-initializer-source.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.project(qualifier, [(found[0], 'original_own_fields_match(own,fields,cid)')],
                          dict(original_own_fields_match=matches))
