"""Render a private staging profile using operator-supplied network scope and image digests."""
import argparse
import ipaddress
from pathlib import Path
import re


def scope(raw):
    network = ipaddress.ip_network(raw)
    if network.version != 4 or network.prefixlen < 8 or network.is_multicast or network.is_loopback or network.is_link_local or network.is_unspecified:
        raise argparse.ArgumentTypeError("Provide an approved IPv4 subnet of /8 or narrower")
    return str(network)


def image(raw):
    if not re.fullmatch(r"[a-zA-Z0-9./:_-]+@sha256:[0-9a-f]{64}", raw):
        raise argparse.ArgumentTypeError("Supply a container image pinned by sha256 digest")
    return raw


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--targets", type=scope, required=True, help="approved HTTPS target CIDR")
    parser.add_argument("--database", type=scope, required=True, help="PostgreSQL address or CIDR")
    for app in ("api", "worker", "web"):
        parser.add_argument("--" + app, type=image, required=True)
    args = parser.parse_args()
    if ipaddress.ip_network(args.targets).overlaps(ipaddress.ip_network(args.database)):
        parser.error("Keep the database outside the application target scope")
    manifest = Path(__file__).with_name("deployment.yaml").read_text()
    manifest = manifest.replace("192.0.2.0/24", args.targets).replace("198.51.100.10/32", args.database)
    for app in ("api", "worker", "web"):
        old = f"ghcr.io/sarkarbikram90/keypath-discovery-{app}:v1.1.0"
        if manifest.count(old) != 1:
            parser.error(f"Unexpected {app} template image")
        manifest = manifest.replace(old, getattr(args, app))
    print(manifest, end="")


if __name__ == "__main__":
    main()
