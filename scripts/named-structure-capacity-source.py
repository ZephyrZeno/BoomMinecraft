"""Extend the native signature sort domain for one verified named Class.

The type-sort domain is not a class-definition or Java execution ledger.
Existing meanings, source epoch and canonical identities remain unchanged.
"""
import copy
import hashlib
import importlib.util
from pathlib import Path


spec = importlib.util.spec_from_file_location('named_capacity_basic', Path(__file__).with_name('method-handle-basic-signature-source.py'))
B = importlib.util.module_from_spec(spec)
spec.loader.exec_module(B)
require = B.require


def extend_reference_sort(model, sorts, record, qualification, new_sort_artifact):
    B.pool_assembly(model, sorts)
    cid = record['type_id']
    require(qualification['verified'] is True and
            (qualification['loader'], qualification['policy']) in ((0, 6), (1, 7), (2, 7), (0, 8))
            and qualification['bytecode_type_verification_complete'] is True
            and qualification['class_id'] == cid == model['type_capacity']
            and qualification['original_Class_SHA256'] == record['source_sha256']
            and qualification['name'] == record['raw_class_name'], 'Exact verified ordinary Class at the sort tail required')
    mirror = record['class_mirror']
    lookup = qualification['policy'] == 8
    require(record['hidden'] is False and mirror['flags'] == int(lookup) and mirror['type_id'] == cid
            and mirror['loader'] == qualification['loader']
            and mirror['module'] == qualification['module']
            and (mirror['module'] == 0 if lookup else mirror['module'] > 0),
            'Concrete ordinary reference in its qualified loader and module required')
    if lookup:
        require(record.get('definition_flags') == 4 and record.get('class_data_present') is False
                and record['raw_class_name'].startswith('java/lang/invoke/BoundMethodHandle$Species_')
                and mirror['raw_access'] == 0x30 and mirror['major'] == 65
                and 0 <= mirror['superclass'] < cid and qualification.get('lookup_type_id') == mirror['superclass']
                and qualification.get('lookup_strong_link_required') is True,
                'A source-qualified strong named bootstrap lookup is required')
    extended = sorts + bytes([1])
    require(new_sort_artifact['digest'] == dict(size=len(extended), sha256=hashlib.sha256(extended).hexdigest()),
            'Complete extended sort bytes must be pinned')
    result = copy.deepcopy(model)
    result.update(type_capacity=cid+1, type_sort_table=copy.deepcopy(new_sort_artifact))
    B.pool_assembly(result, extended)
    require(all(result[key] == model[key] for key in model if key not in ('type_capacity', 'type_sort_table')),
            'Existing immutable sort identities changed')
    return result, extended
