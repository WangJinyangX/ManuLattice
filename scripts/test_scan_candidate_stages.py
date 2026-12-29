import unittest
import scan_candidate_stages as scans


class StageScanTests(unittest.TestCase):
    def test_database_age_and_schema_must_match(self):
        import datetime as dt
        now=dt.datetime(2026,1,1,tzinfo=dt.timezone.utc)
        valid={"Version":2,"UpdatedAt":"2025-12-31T23:55:00Z","NextUpdate":"2026-01-01T00:30:00Z"}
        self.assertTrue(scans.current_database(valid,2,now))
        self.assertFalse(scans.current_database(valid,1,now))
        self.assertFalse(scans.current_database(dict(valid,NextUpdate="2026-01-01T00:00:00Z"),2,now))
        self.assertFalse(scans.current_database(dict(valid,NextUpdate="invalid"),2,now))

    def test_rejects_missing_input_or_inventory_and_retains_every_severity(self):
        identity={"imageId":"sha256:"+"a"*64,"orderedDiffIds":["sha256:"+"b"*64]}
        good={"SchemaVersion":2,"Trivy":{"Version":"0.77.0"},"ArtifactType":"container_image",
              "ArtifactName":"local-ref","Metadata":{"ImageID":identity["imageId"],"DiffIDs":identity["orderedDiffIds"]},
              "Results":[{"Packages":[{"Name":"p"}],"Vulnerabilities":[{"Severity":"LOW"},{"Severity":"UNKNOWN"}],"Secrets":[]}]}
        self.assertEqual(scans.verify_report(good,"local-ref",identity),{"Vulnerabilities":2,"Secrets":0})
        for altered in (dict(good,Results=[]),dict(good,Metadata={}),dict(good,ArtifactName="wrong"),
                        dict(good,Trivy={"Version":"unknown"}),dict(good,Results=[{"Packages":[]}] )):
            with self.assertRaises(ValueError):scans.verify_report(altered,"local-ref",identity)

