"""Synthetic data only. Never connects to devices or requires a registration."""
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from network_projection import project


class Projection(unittest.TestCase):
    def test_absent_and_empty_are_distinct(self):
        self.assertEqual(project({}), {})
        self.assertEqual(project({"PortInfoTable": [], "VlanInfoTable": None}),
                         {"ports": {"total": 0, "rows": []}})

    def test_allowlisted_properties(self):
        fields = {"Name": "fixture-only", "Value": "fixture-only", "Ports": "fixture-only"}
        got = project({
            "PortInfoTable": [dict(fields, Indx="1", Link=2, PhyIfMtu=1500)],
            "IpIntfInfoTable": [dict(fields, Index=10, Addr="192.0.2.43", NetMask="255.255.255.0", Vlan=11, Status="1")],
            "VlanInfoTable": [dict(fields, Id=11, Status=2)],
            "IpRouteInfoTable": [dict(fields, DestIp="2001:db8::", Mask=64, Gateway="2001:db8::1", Interface=10, Type=1, Metric=0)],
            "unlisted": [fields],
        })
        self.assertNotIn("fixture-only", json.dumps(got))
        self.assertEqual(got["ports"]["rows"], [{"id": 1, "link": 2, "mtu": 1500}])
        self.assertEqual(got["interfaces"]["rows"][0]["address"], "192.0.2.43")
        self.assertEqual(got["vlans"]["rows"][0], {"id": 11, "status": 2})
        self.assertEqual(got["routes"]["rows"][0], dict(destination="2001:db8::", mask=64,
                        gateway="2001:db8::1", interface=10, type=1, metric=0))

    def test_certificate_metadata_only(self):
        expiry = "Wed Jan  1 04:44:00 2031"
        got = project({"SlbNewSslCfgCertsTable": [
            {"Type": 1, "Expirty": expiry},
            {"Type": "3", "Expirty": expiry, "Name": "fixture-only", "ID": "fixture-only"},
            {"Type": "4", "Expirty": "Wed Feb 31 04:44:00 2031"},
            {"Type": 5, "Expirty": "fixture-only"},
        ]})
        self.assertEqual(got["certificates"], {"total": 3, "rows": [
            {"type": 3, "expires": expiry}, {"type": 4}, {"type": 5}]})

    def test_reject_malformed_and_arbitrary_values(self):
        got = project({"IpIntfInfoTable": [
            {"Index": False, "Status": -1, "Addr": "fe80::1%fixture-only",
             "NetMask": 999, "Vlan": "a" * 500},
            {"Index": 0, "Addr": "fixture-only", "Vlan": {}, "Status": 4294967296},
        ]})
        self.assertEqual(got["interfaces"], {"total": 2, "rows": [{"id": 0}]})

    def test_row_bounds(self):
        for key, field, target, cap in (
            ("PortInfoTable", "Indx", "ports", 128),
            ("IpIntfInfoTable", "Index", "interfaces", 64),
            ("VlanInfoTable", "Id", "vlans", 128),
            ("IpRouteInfoTable", "Metric", "routes", 128),
            ("SlbNewSslCfgCertsTable", "Type", "certificates", 64),
        ):
            sample = project({key: [{field: 3}] * 200})[target]
            self.assertEqual(sample["total"], 200)
            self.assertEqual(len(sample["rows"]), cap)


if __name__ == "__main__":
    unittest.main()
