"""Read-only native facts for a supplied Class directory, never a load seed."""
import struct
import unittest


def require(value,message):
    if not value:raise ValueError(message)


def decode(raw,*,source_epoch,class_ids=(116049,5222,51138,4761),type_capacity=116050,name_capacity=53591):
    require(len(raw)==192 and struct.unpack_from('<4I',raw)==(0x4644534e,1,192,1),'Complete post-original-entry ABI1 report required')
    require(raw[16:48]==raw[48:80]and raw[152:]==bytes(40),'Observer Context equality and zero reserved bytes required')
    require(type(source_epoch)is int and 0<source_epoch<2**64 and struct.unpack_from('<Q',raw,136)[0]==source_epoch,'Current exact source epoch required')
    require(len(class_ids)==len(set(class_ids))==4 and all(type(c)is int and 0<=c<type_capacity for c in class_ids),'Four explicit source-bound Class IDs required')
    require(struct.unpack_from('<3I',raw,124)==(type_capacity,name_capacity,3),'Current type/name/loader capacities required')
    kind,pc,uid,depth,pending,opaque=struct.unpack_from('<4I2Q',raw,16);rows=[]
    for i,cid in enumerate(class_ids):
        entry,phase=struct.unpack_from('<2I',raw,88+8*i)
        require(phase in(0,1,2,3)and entry in(0,cid+1)and(phase!=2 or entry==cid+1),'Actual Class entry and native phase must agree')
        rows.append(dict(class_id=cid,loaded_entry=entry,definition_phase=phase))
    mirror=struct.unpack_from('<Q',raw,80)[0];clinit=struct.unpack_from('<I',raw,120)[0]
    require(clinit in(0,1,2,3)and(rows[0]['definition_phase']!=2 or mirror!=0),'Commit requires a real canonical mirror, not just a reservation')
    return dict(verified=True,original_Context=dict(kind=kind,PC=pc,UID=uid,depth=depth,pending=pending,opaque=opaque),observer_Context_unchanged=True,generated_Class_mirror=mirror,rows=rows,generated_Class_committed=rows[0]['definition_phase']==2,generated_clinit_state=clinit,original_Main_return=struct.unpack_from('<Q',raw,144)[0],Source_epoch=source_epoch,executable_policy4_inferred=False,full_game_ready=False)


def decode_cohort(raw_reports,*,class_ids,source_epoch,type_capacity,name_capacity):
    """Require every source-bound observer, not merely the newest proxy, to pass."""
    require(isinstance(raw_reports,dict) and isinstance(class_ids,dict) and bool(class_ids)
            and raw_reports.keys()==class_ids.keys(),'Exact nonempty source-bound report cohort required')
    require(all(isinstance(name,str) and bool(name) for name in class_ids),'Explicit report names required')
    require(all(isinstance(ids,(tuple,list)) and len(ids)==4 for ids in class_ids.values()),
            'Four explicit Class IDs per report required')
    generated=[ids[0] for ids in class_ids.values()]
    require(all(type(cid)is int for cid in generated) and len(generated)==len(set(generated)),
            'Each observer must describe a distinct generated Class')
    results={name:decode(raw_reports[name],source_epoch=source_epoch,class_ids=ids,
                         type_capacity=type_capacity,name_capacity=name_capacity)
             for name,ids in class_ids.items()}
    first=next(iter(results.values()))
    for name,value in results.items():
        require(value['generated_Class_committed'] and value['generated_clinit_state']==2
                and all(row['definition_phase']==2 for row in value['rows']),
                'Every generated Class and dependency must be committed and initialized: '+name)
        require(value['original_Context']==first['original_Context']
                and value['original_Main_return']==first['original_Main_return'],
                'All observers must preserve the same original entry result: '+name)
    mirrors=[value['generated_Class_mirror'] for value in results.values()]
    require(len(mirrors)==len(set(mirrors)),'Distinct generated Classes require distinct canonical mirrors')
    return results


class ApplicationReportTests(unittest.TestCase):
    def report(self,committed=True):
        raw=bytearray(192);struct.pack_into('<4I',raw,0,0x4644534e,1,192,1)
        raw[16:48]=raw[48:80]=struct.pack('<4I2Q',20,3,99,0,0,0);struct.pack_into('<Q',raw,80,4096)
        for i,cid in enumerate([116049,5222,51138,4761]):struct.pack_into('<2I',raw,88+i*8,cid+1 if committed or i else 0,2 if committed or i else 0)
        struct.pack_into('<3I',raw,124,116050,53591,3);struct.pack_into('<Q',raw,136,123)
        return raw
    def test_actual_commit_remains_distinct_from_game_success(self):
        value=decode(self.report(),source_epoch=123)
        self.assertTrue(value['generated_Class_committed']);self.assertFalse(value['full_game_ready'])
    def test_allocated_mirror_without_commit_is_not_success(self):
        value=decode(self.report(False),source_epoch=123)
        self.assertFalse(value['generated_Class_committed']);self.assertNotEqual(value['generated_Class_mirror'],0)
    def test_wrong_epoch_scope_entry_and_context_are_rejected(self):
        for offset,value in[(88,116049),(124,116049),(128,53590),(132,2)]:
            raw=self.report();struct.pack_into('<I',raw,offset,value)
            with self.assertRaises(ValueError):decode(raw,source_epoch=123)
        raw=self.report();raw[48]^=1
        with self.assertRaises(ValueError):decode(raw,source_epoch=123)
        with self.assertRaises(ValueError):decode(self.report(),source_epoch=124)
    def test_commit_with_missing_mirror_or_incomplete_entry_is_rejected(self):
        for offset in(80,88):
            raw=self.report();struct.pack_into('<I',raw,offset,0)
            with self.assertRaises(ValueError):decode(raw,source_epoch=123)


class ApplicationCohortTests(unittest.TestCase):
    def cohort(self):
        ids={str(i):(cid,5222,6000+i,4761) for i,cid in enumerate((116048,116049,116050,116107,116109))}
        reports={}
        for name,classes in ids.items():
            raw=bytearray(192);struct.pack_into('<4I',raw,0,0x4644534e,1,192,1)
            raw[16:48]=raw[48:80]=struct.pack('<4I2Q',20,122,50646,0,0,0)
            struct.pack_into('<Q',raw,80,0x100000+classes[0]*8)
            for i,cid in enumerate(classes):struct.pack_into('<2I',raw,88+i*8,cid+1,2)
            struct.pack_into('<4I',raw,120,2,116110,53594,3)
            struct.pack_into('<Q',raw,136,123)
            reports[name]=raw
        return reports,ids
    def read(self,reports,ids):
        return decode_cohort(reports,class_ids=ids,source_epoch=123,type_capacity=116110,name_capacity=53594)
    def test_complete_five_class_cohort_does_not_claim_full_game(self):
        reports,ids=self.cohort();values=self.read(reports,ids)
        self.assertEqual(len(values),5)
        self.assertTrue(all(v['generated_clinit_state']==2 for v in values.values()))
        self.assertTrue(all(not v['full_game_ready'] for v in values.values()))
    def test_middle_uninitialized_class_is_rejected_even_when_endpoints_pass(self):
        for state in (0,1,3):
            reports,ids=self.cohort();struct.pack_into('<I',reports['2'],120,state)
            with self.assertRaises(ValueError):self.read(reports,ids)
    def test_missing_extra_or_reserved_only_middle_report_is_rejected(self):
        reports,ids=self.cohort();reports.pop('2')
        with self.assertRaises(ValueError):self.read(reports,ids)
        reports,ids=self.cohort();reports['extra']=reports['0']
        with self.assertRaises(ValueError):self.read(reports,ids)
        reports,ids=self.cohort();struct.pack_into('<2I',reports['2'],88,0,0)
        with self.assertRaises(ValueError):self.read(reports,ids)
    def test_incomplete_dependency_is_rejected(self):
        reports,ids=self.cohort();struct.pack_into('<I',reports['2'],100,1)
        with self.assertRaises(ValueError):self.read(reports,ids)
    def test_different_original_context_or_return_is_rejected(self):
        reports,ids=self.cohort()
        for at in (16,48):struct.pack_into('<I',reports['2'],at,21)
        with self.assertRaises(ValueError):self.read(reports,ids)
        reports,ids=self.cohort();struct.pack_into('<Q',reports['2'],144,1)
        with self.assertRaises(ValueError):self.read(reports,ids)
    def test_duplicate_class_or_mirror_is_rejected(self):
        reports,ids=self.cohort();ids['2']=ids['0']
        with self.assertRaises(ValueError):self.read(reports,ids)
        reports,ids=self.cohort();reports['2'][80:88]=reports['0'][80:88]
        with self.assertRaises(ValueError):self.read(reports,ids)


if __name__=='__main__':unittest.main()
