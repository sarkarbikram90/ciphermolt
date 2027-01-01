"""Offline metadata and evidence adapters for CipherMolt. No network access."""

import argparse
from datetime import datetime, timezone
import json
import math
import sys


def inventory(source, data):
    """Extract selected identifiers only. Never forward a raw provider object."""
    result = []

    def add(kind, name, version=None, algorithm=None):
        row = dict(kind=kind, name=name, version=version, algorithm=algorithm)
        if not isinstance(name, str) or not name:
            raise ValueError("Missing asset name")
        result.append({k: v for k, v in row.items() if v})

    if source in ("kubernetes", "istio"):
        for obj in data["items"]:
            meta = obj["metadata"]
            name = meta.get("namespace", "default") + "/" + meta["name"]
            kind = obj["kind"]
            spec = obj.get("spec", {})
            if kind == "Ingress":
                add("ingress", name)
                for tls in spec.get("tls", []):
                    if tls.get("secretName"):
                        add("certificate", meta.get("namespace", "default") + "/" + tls["secretName"])
            elif kind == "Gateway":
                add("gateway", name)
                for listener in spec.get("listeners", []):
                    for ref in listener.get("tls", {}).get("certificateRefs", []):
                        add("certificate", ref.get("namespace", meta.get("namespace", "default")) + "/" + ref["name"])
            elif kind == "Certificate":
                add("certificate", name, algorithm=spec.get("privateKey", {}).get("algorithm"))
                ref = spec.get("issuerRef")
                if ref:
                    add("ca", ref.get("kind", "Issuer") + "/" + ref["name"])
            elif kind in ("PeerAuthentication", "DestinationRule", "VirtualService"):
                add("mesh", name, spec.get("mtls", {}).get("mode"))
            else:
                raise ValueError("Unsupported resource. Provide an allowlisted resource list")
    elif source == "cyclonedx":
        if data["bomFormat"] != "CycloneDX":
            raise ValueError("Expected CycloneDX")
        pending = list(data.get("components", []))
        while pending:
            c = pending.pop()
            pending.extend(c.get("components", []))
            if c["type"] in ("application", "library", "framework"):
                name = c.get("group", "") + "/" + c["name"] if c.get("group") else c["name"]
                add("application" if c["type"] == "application" else "library", name, c.get("version"))
            if c["type"] == "cryptographic-asset":
                kind = c["cryptoProperties"]["assetType"]
                add({"algorithm": "algorithm", "certificate": "certificate", "protocol": "application"}.get(kind, "key"), c["name"])
    elif source == "aws-kms":
        for k in data.get("Keys", [data.get("KeyMetadata", {})]):
            add("key", k.get("KeyArn") or k.get("Arn") or k["KeyId"], algorithm=k.get("KeySpec"))
    elif source == "gcp-kms":
        for k in data if isinstance(data, list) else data["cryptoKeys"]:
            add("key", k["name"], k.get("primary", {}).get("name"),
                k.get("primary", {}).get("algorithm") or k.get("versionTemplate", {}).get("algorithm"))
    elif source == "azure-kv":
        for item in data if isinstance(data, list) else data["value"]:
            k = item.get("key", item)
            add("key", k["kid"], algorithm=k.get("kty"))
    elif source == "vault":
        for name in data["data"]["keys"]:
            add("key", name)
    elif source == "source":
        # An authorized build pipeline can produce this manifest with go list -m -json,
        # pip list --format=json, or a package-lock/project.assets.json export.
        if isinstance(data, list):
            for pkg in data:
                add("library", pkg.get("Path") or pkg["name"], pkg.get("Version") or pkg.get("version"))
        elif "libraries" in data:
            for key in data["libraries"]:
                name, version = key.rsplit("/", 1)
                add("library", name, version)
        else:
            for key, pkg in data["packages"].items():
                if key:
                    add("library", pkg.get("name") or key.split("node_modules/")[-1], pkg.get("version"))
    elif source in ("adcs", "venafi", "keyfactor", "digicert"):
        for c in data:
            add("certificate", c["fingerprint"], algorithm=c.get("algorithm"))
            add("ca", c["issuer"])
    elif source in ("hsm", "cmdb", "ci"):
        for row in data:
            add(row["kind"], row["name"], row.get("version"), row.get("algorithm"))
    else:
        raise ValueError("Unrecognized input format")
    if not result or len(result) > 2000:
        raise ValueError("Expected 1–2000 assets. Split by stable source scope")
    for row in result:
        for value in row.values():
            if not isinstance(value, str) or len(value) > 256 or "\n" in value or "\r" in value or "PRIVATE KEY" in value.upper() or "-----BEGIN" in value:
                raise ValueError("Unacceptable metadata")
    return result


def telemetry(data, reference, recovery, now):
    if data["status"] != "success" or data["data"]["resultType"] != "vector":
        raise ValueError("Expected successful Prometheus instant vector")
    health = {}
    required = {"samples", "failures", "transaction_ok", "p95_ms"}
    stamps = set()
    for series in data["data"]["result"]:
        labels = series["metric"]
        path, field = labels["path"], labels["signal"]
        stamp, raw = series["value"]
        stamps.add(stamp)
        value = float(raw)
        row = health.setdefault(path, {})
        if not math.isfinite(value) or value < 0 or field not in required or field in row:
            raise ValueError("Bad, unknown or duplicate signal")
        if field == "transaction_ok":
            if value not in (0, 1):
                raise ValueError("Expected 0 or 1")
            value = bool(value)
        elif field != "p95_ms":
            if value != int(value):
                raise ValueError("Expected integral counts")
            value = int(value)
        row[field] = value
    if len(stamps) != 1 or not 0 <= now - stamps.pop() <= 300:
        raise ValueError("Expected one timestamp from the past five minutes")
    if any(set(row) != required or row["samples"] < 1 or row["failures"] > row["samples"] for row in health.values()):
        raise ValueError("Incomplete or inconsistent path measurements")
    return dict(reference=reference, health=health, recovery_seconds=recovery)


def tickets(data, dest):
    rows = []
    for service in data["services"]:
        for f in service["evaluation"]["findings"]:
            if f["result"] not in ("FAIL", "UNKNOWN"):
                continue
            key = "/".join([service["id"], f["path"], f["rule"]])
            title = f'{service["name"]} · {f["path"]} · {f["rule"]} · {f["result"]}'
            body = f'{key}\n{f["reason"]}\nOwner {f["owner"]}\nState {f["state"]}\nRun {f.get("run_id", "missing")}'
            if dest == "servicenow":
                rows.append(dict(correlation_id=key, short_description=title, description=body))
            elif dest == "jira":
                rows.append(dict(summary=title, description=body, external_id=key))
            else:
                rows.append(dict(title=title, body=body, external_id=key))
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("format")
    parser.add_argument("--scope")
    parser.add_argument("--reference")
    parser.add_argument("--observed-at")
    parser.add_argument("--recovery", type=int, default=0)
    args = parser.parse_args()
    data = json.load(sys.stdin)
    if args.format in ("servicenow", "jira", "github", "gitlab"):
        out = tickets(data, args.format)
    elif args.format == "gate":
        findings = [f for s in data["services"] for f in s["evaluation"]["findings"]]
        age = datetime.now(timezone.utc) - datetime.fromisoformat(data["at"].replace("Z", "+00:00"))
        if not data["services"] or not 0 <= age.total_seconds() < 60 or any(
            not s["evaluation"]["findings"] or s["coverage"]["required"] < 1 or
            s["coverage"]["observed"] != s["coverage"]["required"] for s in data["services"]
        ) or any(f["result"] not in ("PASS", "OUT_OF_SCOPE") for f in findings):
            sys.exit("Gate blocked. Review coverage, freshness and open rules")
        out = {"gate": "pass", "services": len(data["services"])}
    elif args.format == "prometheus":
        if not args.reference:
            parser.error("--reference required")
        out = telemetry(data, args.reference, args.recovery, datetime.now(timezone.utc).timestamp())
    else:
        if not args.reference or not args.scope or not args.observed_at:
            parser.error("inventory requires --scope, --observed-at and --reference")
        out = dict(source=args.format, scope=args.scope, reference=args.reference,
                   observed_at=args.observed_at, assets=inventory(args.format, data))
    print(json.dumps(out, indent=2, allow_nan=False))


if __name__ == "__main__":
    try:
        main()
    except (ValueError, KeyError, TypeError, AttributeError, OverflowError) as exc:
        sys.exit("Invalid exchange input. Check the format and fields (" + type(exc).__name__ + ")")
