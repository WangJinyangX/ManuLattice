import io
import unittest

import maven_input_evidence as inputs


class MavenInputEvidenceTest(unittest.TestCase):
    def setUp(self):
        self.rows = {}
        path = 'org/example/bom/1.2/bom-1.2.pom'
        inputs.observe(path.split('/'), io.BytesIO(b'<project/>'), self.rows)
        self.source = path

    def test_parent_bom_has_coordinates_and_actual_bytes_even_without_a_jar(self):
        observed = self.rows[self.source]
        self.assertEqual(len(observed['sha256']), 64)
        self.assertEqual(inputs.sbom(self.rows)['components'][0]['purl'], 'pkg:maven/org.example/bom@1.2')
        with self.assertRaises(ValueError):
            inputs.observe(self.source.split('/'), io.BytesIO(b'<project/>'), self.rows)
        with self.assertRaises(ValueError):
            inputs.sbom({self.source: dict(observed, version='different')})
        with self.assertRaises(ValueError):
            inputs.sbom({})

    def test_zero_without_the_actual_coordinate_is_not_evidence(self):
        report = {'SchemaVersion': 2, 'Trivy': {'Version':'0.77.0'}, 'Results': [{'Class':'os-pkgs','Packages':[{'Name':'an-os-package'}]}]}
        with self.assertRaises(ValueError):
            inputs.verify_report(report, self.rows)
        report['Results'] = [{'Class':'lang-pkgs', 'Packages':[{'Identifier': {'PURL':'pkg:maven/org.example/bom@wrong'}}]}]
        with self.assertRaises(ValueError):
            inputs.verify_report(report, self.rows)

    def test_all_severities_propagate_to_the_gate(self):
        row = {'Class':'lang-pkgs', 'Packages':[{'Identifier': {'PURL':'pkg:maven/org.example/bom@1.2'}}],
               'Vulnerabilities':[{'Severity':'LOW'}, {'Severity':'UNKNOWN'}]}
        report = {'SchemaVersion': 2, 'Trivy': {'Version':'0.77.0'}, 'Results':[row]}
        self.assertEqual(inputs.verify_report(report, self.rows)['findings'], 2)
        self.assertEqual(inputs.verify_report(report, self.rows)['expectedCount'], 1)
