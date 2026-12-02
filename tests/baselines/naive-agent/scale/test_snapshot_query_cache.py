import copy
import json
import unittest
from unittest.mock import patch

import snapshot_reader as reader


class QueryCacheTests(unittest.TestCase):
    def setUp(self):
        reader.SELECTION_CACHE.clear()
        reader.SELECTION_CACHE_BYTES=0
        self.bundle={'views':{'raw':[
            {'devices':['a'],'record':{'kind':'routes','stdout':'route α\n'+('x'*70000),'marker':'FIRST'}},
            {'devices':['a','b'],'record':{'kind':'filters','stdout':'-A INPUT -j DROP','marker':'SECOND'}},
            {'devices':['b'],'record':{'kind':'routes','stdout':'route β','marker':'THIRD'}}]}}

    def uncached(self,args):
        lines=[]
        for entry in self.bundle['views'][args['view']]:
            if args.get('devices') and not set(args['devices']).intersection(entry['devices']):continue
            row=entry['record']
            if args.get('kinds') and row['kind'] not in args['kinds']:continue
            line=reader.encode(row)
            if args.get('filter','').casefold() not in line.casefold():continue
            lines.append(reader.encode({k:row[k]for k in args['fields']if k in row}) if args.get('fields')else line)
        data='\n'.join(lines);start=max(0,args.get('offset',0));limit=max(100,min(32000,args.get('limit',20000)))
        return reader.content({'records':len(lines),'characters':len(data),'offset':start,'data':data[start:start+limit]})

    def test_pages_and_filters_preserve_exact_responses(self):
        before=copy.deepcopy(self.bundle)
        with patch.object(reader,'capture',return_value=self.bundle):
            for devices in ([],['a'],['b'],['b','a']):
                for kinds in ([],['routes'],['filters']):
                    for fields in ([],['stdout','kind'],['kind','stdout']):
                        for needle in ('','FIRST','route α','no match'):
                            for offset in (0,100,31999,64000,99999):
                                args=dict(network='network',view='raw',devices=devices,kinds=kinds,fields=fields,filter=needle,offset=offset,limit=32000)
                                self.assertEqual(reader.read('observe',args),self.uncached(args))
        self.assertEqual(before,self.bundle)

    def test_repeated_pages_reuse_selection_and_cache_is_bounded(self):
        with patch.object(reader,'capture',return_value=self.bundle)as source:
            reader.selected_records('network','raw',set(),set(),[],'')
            reader.selected_records('network','raw',set(),set(),[],'')
            self.assertEqual(source.call_count,1)
            for index in range(12):reader.selected_records('network','raw',set(),set(),[],str(index))
            self.assertLessEqual(len(reader.SELECTION_CACHE),8)
            self.assertLessEqual(reader.SELECTION_CACHE_BYTES,reader.SELECTION_CACHE_LIMIT)

    def test_oversized_selection_is_returned_without_retaining_it(self):
        with patch.object(reader,'capture',return_value=self.bundle),patch.object(reader,'SELECTION_CACHE_LIMIT',10):
            count,data=reader.selected_records('network','raw',set(),set(),[],'')
            self.assertEqual(count,3)
            self.assertGreater(len(data),70000)
            self.assertFalse(reader.SELECTION_CACHE)


if __name__=='__main__':unittest.main()
