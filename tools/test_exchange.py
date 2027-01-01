import unittest

from exchange import inventory, telemetry, tickets


class Exchange(unittest.TestCase):
    def test_metadata(self):
        self.assertEqual(inventory("aws-kms", {"KeyMetadata": {"Arn": "id", "KeySpec": "AES_256", "Description": "ignore"}}),
                         [{"kind": "key", "name": "id", "algorithm": "AES_256"}])
        self.assertEqual(inventory("azure-kv", {"value": [{"kid": "key1", "extra": "drop"}]})[0]["name"], "key1")
        self.assertEqual(inventory("gcp-kms", [{"name": "key", "primary": {"algorithm": "AES"}}])[0]["algorithm"], "AES")
        self.assertEqual(inventory("vault", {"data": {"keys": ["example"]}})[0]["name"], "example")
        data = {"items": [{"kind": "Ingress", "metadata": {"name": "api"}, "spec": {"tls": [{"secretName": "tls"}]}}]}
        self.assertEqual(inventory("kubernetes", data)[1]["name"], "default/tls")
        data["items"][0]["kind"] = "Secret"
        with self.assertRaises(ValueError):
            inventory("kubernetes", data)
        bom = {"bomFormat": "CycloneDX", "components": [{"type": "library", "name": "example", "version": "v2"}]}
        self.assertEqual(inventory("cyclonedx", bom)[0], inventory("source", [{"Path": "example", "Version": "v2"}])[0])
        self.assertEqual(inventory("source", {"libraries": {"example/v2": {}}})[0]["version"], "v2")
        for source in ["adcs", "venafi", "keyfactor", "digicert"]:
            self.assertEqual(len(inventory(source, [{"fingerprint": "example", "issuer": "ca"}])), 2)

    def test_measurement(self):
        result = [{"metric": {"path": "tcp", "signal": name}, "value": [101, value]}
                  for name, value in [("samples", "20"), ("failures", "0"), ("transaction_ok", "1"), ("p95_ms", "20.5")]]
        data = {"status": "success", "data": {"resultType": "vector", "result": result}}
        self.assertTrue(telemetry(data, "r", 0, 102)["health"]["tcp"]["transaction_ok"])
        with self.assertRaises(ValueError):
            telemetry(data, "r", 0, 1000)
        result.append(result[0])
        with self.assertRaises(ValueError):
            telemetry(data, "r", 0, 102)
        result.pop()
        result.pop()
        with self.assertRaises(ValueError):
            telemetry(data, "r", 0, 102)

    def test_ticket(self):
        f = dict(result="UNKNOWN", path="tcp", rule="trust", owner="ops", state="open", reason="missing")
        data = dict(services=[dict(id="s", name="demo", evaluation=dict(findings=[f, dict(result="PASS")]))])
        self.assertEqual(tickets(data, "servicenow")[0]["correlation_id"], "s/tcp/trust")
        self.assertEqual(len(tickets(data, "jira")), 1)
