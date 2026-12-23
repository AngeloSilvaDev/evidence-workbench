"""Regression tests for secure Nmap XML parsing."""
from pathlib import Path
from tempfile import NamedTemporaryFile
import unittest

from evidence_files import parse_nmap


class NmapXmlSecurityTests(unittest.TestCase):
    def parse_bytes(self, content):
        with NamedTemporaryFile(suffix=".xml") as xml_file:
            xml_file.write(content)
            xml_file.flush()
            return parse_nmap(Path(xml_file.name))

    def test_accepts_standard_nmap_doctype(self):
        result = self.parse_bytes(b"<!DOCTYPE nmaprun><nmaprun/>")
        self.assertEqual(result["scanner"], "nmap")

    def test_rejects_external_dtd(self):
        with self.assertRaises(ValueError):
            self.parse_bytes(b'<!DOCTYPE nmaprun SYSTEM "https://example.invalid/x"><nmaprun/>')

    def test_rejects_xxe_entity(self):
        with self.assertRaises(ValueError):
            self.parse_bytes(b'<!DOCTYPE nmaprun [<!ENTITY x SYSTEM "file:///etc/passwd">]><nmaprun args="&x;"/>')


if __name__ == "__main__":
    unittest.main()
