import unittest
import build_candidate_stages as stage


class CandidateStagesTest(unittest.TestCase):
    def test_all_actual_recipes_and_inputs_are_in_the_build_graph(self):
        refs={k:"local:"+k for k in stage.COMPONENTS}
        graph,ledger=stage.make_graph(refs,"a"*40,"v0.5.0","test-1",refs,maintained_context=".local/release/maintained-native/verified-context")
        self.assertEqual(set(ledger),{'api-toolchain','api-build','api-final','web-frontend-build','web-build','web-final',
                                      'agent-build','agent-final','db-fetch','db-compiler','db-final'})
        self.assertEqual(set(graph['group']['default']['targets']),set(ledger))
        for k,entry in ledger.items():
            spec=graph['target'][k]
            self.assertEqual(spec['output'],['type=docker'])
            self.assertEqual(spec['platforms'],['linux/amd64'])
            self.assertRegex(entry['base'],r'@sha256:[0-9a-f]{64}$')
            self.assertEqual(spec['tags'],[entry['ref']])
        self.assertEqual(ledger['api-toolchain']['base'],ledger['api-build']['base'])
        self.assertEqual(ledger['web-build']['base'],ledger['web-frontend-build']['base'])
        self.assertEqual(ledger['db-fetch']['base'],ledger['db-final']['base'])
        self.assertEqual(ledger['api-final']['ref'],refs['api'])
        self.assertNotIn('labels',graph['target']['api-build'])
        self.assertEqual(graph['target']['api-final']['labels']['org.opencontainers.image.revision'],'a'*40)
        for n in ('agent-build','agent-final'):self.assertEqual(graph['target'][n]['contexts']['maintained_native'],'.local/release/maintained-native/verified-context')
        for n in set(ledger)-{'agent-build','agent-final'}:self.assertNotIn('maintained_native',graph['target'][n].get('contexts',{}))

    def test_required_maintained_native_context_is_not_arbitrary_or_optional(self):
        refs={'agent':'local:agent'}
        for value in (None,'https://example.invalid/file','.local/release/maintained-native/../other','/outside','C:/outside'):
            with self.assertRaises(ValueError):stage.make_graph(refs,'a'*40,'v0.5.0','test-1',refs,maintained_context=value)
        db={'db':'local:db'};graph,_=stage.make_graph(db,'a'*40,'v0.5.0','test-1',db)
        self.assertNotIn('maintained_native',graph['target']['db-final'].get('contexts',{}))

    def test_unpinned_or_hidden_unexported_stages_rejected(self):
        for text in ('FROM node:latest','FROM alpine@sha256:'+('c'*64)+'\nFROM a:latest'):
            with self.assertRaises(ValueError):stage.stages(text)

    def test_metadata_from_another_build_cannot_be_substituted(self):
        cfg="sha256:"+"9"*64;top="sha256:"+"a"*64
        meta={"api-final":{"containerimage.config.digest":cfg,"containerimage.digest":top}}
        for i in (cfg,top):
            self.assertEqual(stage.verify_identity(meta,"api-final",{"imageId":i}),{"configDigest":cfg,"buildOutputDigest":top})
        for notes,actual in (({},cfg),({"api-final":{}},cfg),({"api-final":{"containerimage.config.digest":cfg}},cfg),(meta,"sha256:"+"1"*64)):
            with self.assertRaises(ValueError):stage.verify_identity(notes,"api-final",{"imageId":actual})


if __name__=="__main__":
    unittest.main()
