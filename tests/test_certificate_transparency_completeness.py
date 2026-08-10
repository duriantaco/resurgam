from __future__ import annotations

import json
import unittest
from datetime import datetime, timezone
from typing import Any

from resurgam.intelligence.collectors.certificate_transparency import (
    CertificateTransparencyCollector,
)
from resurgam.intelligence.collectors.http import HTTPResponse
from resurgam.intelligence.model import Entity


class _SequenceClient:
    def __init__(self, rows: tuple[Any, ...]) -> None:
        self._rows = iter(rows)

    def get(
        self,
        url: str,
        *,
        headers: dict[str, str] | None = None,
    ) -> HTTPResponse:
        del headers
        body = json.dumps(next(self._rows), sort_keys=True).encode("utf-8")
        return HTTPResponse(
            url=url,
            status=200,
            headers={"Content-Type": "application/json"},
            body=body,
        )


class CertificateTransparencyCompletenessTests(unittest.TestCase):
    def test_malformed_retained_scalar_fields_make_coverage_partial(self) -> None:
        row = {
            "id": 77,
            "issuer_ca_id": "7",
            "issuer_name": [],
            "common_name": "example.com",
            "name_value": "example.com",
            "not_before": "   ",
            "not_after": False,
            "serial_number": {"unexpected": "shape"},
            "entry_timestamp": "\x00",
        }
        collector = CertificateTransparencyCollector(
            client=_SequenceClient(([row], [])),
            clock=lambda: datetime(2026, 8, 9, tzinfo=timezone.utc),
        )

        batch = collector.collect(Entity("domain", "example.com", "example.com"))

        self.assertEqual(batch.coverage[0].status, "partial")
        gap = next(
            item
            for item in batch.coverage[0].gaps
            if "malformed scalar values withheld" in item
        )
        for field_name in (
            "entry_timestamp",
            "issuer_ca_id",
            "issuer_name",
            "not_after",
            "not_before",
            "serial_number",
        ):
            self.assertIn(field_name, gap)
        self.assertTrue(
            any("malformed scalar fields withheld" in item for item in batch.warnings)
        )
        self.assertIs(dict(batch.observation.properties)["truncated"], True)
        batch.validate()


if __name__ == "__main__":
    unittest.main()
