#!/usr/bin/env python3
"""Create an offline deployment CA or issue a unique server/operator/agent identity.

Store output outside Git. The CA private key must never be installed on endpoints.
"""
import argparse
import hashlib
import ipaddress
import os
from pathlib import Path
import re
import secrets
import ssl
import subprocess
import tempfile


def run(arguments):
    subprocess.run(["openssl", *map(str, arguments)], check=True, stdout=subprocess.DEVNULL)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["init-ca", "init-intermediate", "issue"])
    parser.add_argument("--ca-dir", required=True, type=Path)
    parser.add_argument("--issuer-dir", type=Path, help="Optional intermediate CA directory for issuing leaf certs")
    parser.add_argument("--output", type=Path)
    parser.add_argument("--name", default="Sentinel Deployment")
    parser.add_argument("--server-name", help="Server DNS name or IP; omit for agent/operator certificates")
    args = parser.parse_args()
    if not re.fullmatch(r"[a-zA-Z0-9 _.-]{1,100}", args.name):
        raise SystemExit("Use a simple certificate name: letters, digits, spaces, _, . or -")
    os.umask(0o077)
    args.ca_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    key, cert = args.ca_dir / "ca.key", args.ca_dir / "ca.crt"
    if args.action == "init-ca":
        if key.exists() or cert.exists():
            raise SystemExit("Refusing to overwrite an existing CA")
        run(["req", "-x509", "-newkey", "rsa:3072", "-nodes", "-keyout", key, "-out", cert,
             "-subj", "/CN=" + args.name, "-days", "3650", "-addext", "basicConstraints=critical,CA:TRUE,pathlen:1",
             "-addext", "keyUsage=critical,keyCertSign,cRLSign",
             "-addext", "subjectKeyIdentifier=hash",
             "-addext", "authorityKeyIdentifier=keyid:always"])
        print("CA created. Keep ca.key offline; distribute only ca.crt.")
        return
    if args.action == "init-intermediate":
        if not args.output or not key.is_file() or not cert.is_file():
            raise SystemExit("Existing root CA and --output are required")
        bc = subprocess.run(["openssl", "x509", "-in", str(cert), "-noout", "-ext", "basicConstraints"],
                            capture_output=True, text=True, check=True).stdout
        if "pathlen:0" in bc:
            raise SystemExit("Root CA has pathlen:0 and cannot sign an intermediate CA; re-issue root CA or use root as issuing CA")
        args.output.mkdir(parents=True, exist_ok=True, mode=0o700)
        int_key, int_cert = args.output / "ca.key", args.output / "ca.crt"
        if int_key.exists() or int_cert.exists():
            raise SystemExit("Refusing to overwrite an existing intermediate CA")
        with tempfile.TemporaryDirectory(dir=args.output) as temporary:
            csr, ext = Path(temporary) / "int.csr", Path(temporary) / "ext.txt"
            ext.write_text("basicConstraints=critical,CA:TRUE,pathlen:0\n"
                           "keyUsage=critical,keyCertSign,cRLSign\n"
                           "subjectKeyIdentifier=hash\n"
                           "authorityKeyIdentifier=keyid:always\n")
            run(["req", "-newkey", "rsa:3072", "-nodes", "-keyout", int_key, "-out", csr, "-subj", "/CN=" + args.name])
            run(["x509", "-req", "-in", csr, "-CA", cert, "-CAkey", key, "-set_serial", "0x" + secrets.token_hex(16),
                 "-out", int_cert, "-days", "1825", "-extfile", ext])
        run(["verify", "-x509_strict", "-CAfile", cert, int_cert])
        (args.output / "root.crt").write_bytes(cert.read_bytes())
        (args.output / "chain.crt").write_bytes(int_cert.read_bytes() + cert.read_bytes())
        print("Intermediate CA created.")
        return
    issuer_dir = (args.issuer_dir or args.ca_dir).resolve()
    issuer_key, issuer_cert = issuer_dir / "ca.key", issuer_dir / "ca.crt"
    if not args.output or not cert.is_file() or not issuer_key.is_file() or not issuer_cert.is_file():
        raise SystemExit("Existing CA and --output are required")
    args.output.mkdir(parents=True, exist_ok=True, mode=0o700)
    output_key, output_cert = args.output / "identity.key", args.output / "identity.crt"
    if output_key.exists() or output_cert.exists():
        raise SystemExit("Refusing to overwrite an existing identity")
    extension = ("basicConstraints=critical,CA:FALSE\n"
                 "keyUsage=critical,digitalSignature,keyEncipherment\n"
                 "subjectKeyIdentifier=hash\n"
                 "authorityKeyIdentifier=keyid:always\n")
    verify_identity = ["verify", "-x509_strict"]
    if args.server_name:
        try:
            ipaddress.ip_address(args.server_name)
            san = "IP:" + args.server_name
            verify_identity += ["-purpose", "sslserver", "-verify_ip", args.server_name]
        except ValueError:
            if not re.fullmatch(r"[a-zA-Z0-9.-]{1,253}", args.server_name):
                raise SystemExit("Invalid server DNS name")
            san = "DNS:" + args.server_name
            verify_identity += ["-purpose", "sslserver", "-verify_hostname", args.server_name]
        extension += "extendedKeyUsage=serverAuth\nsubjectAltName=" + san + "\n"
    else:
        extension += "extendedKeyUsage=clientAuth\n"
        verify_identity += ["-purpose", "sslclient"]
    with tempfile.TemporaryDirectory(dir=args.output) as temporary:
        csr, ext = Path(temporary) / "request.csr", Path(temporary) / "extensions.txt"
        ext.write_text(extension)
        run(["req", "-newkey", "rsa:3072", "-nodes", "-keyout", output_key, "-out", csr, "-subj", "/CN=" + args.name])
        run(["x509", "-req", "-in", csr, "-CA", issuer_cert, "-CAkey", issuer_key, "-set_serial", "0x" + secrets.token_hex(16),
             "-out", output_cert, "-days", "365", "-extfile", ext])
    verify_cmd = [*verify_identity, "-CAfile", cert]
    using_intermediate = issuer_dir != args.ca_dir.resolve()
    if using_intermediate:
        verify_cmd += ["-untrusted", issuer_cert]
    run([*verify_cmd, output_cert])
    if using_intermediate:
        output_cert.write_bytes(output_cert.read_bytes() + issuer_cert.read_bytes())
    (args.output / "ca.crt").write_bytes(cert.read_bytes())
    der = ssl.PEM_cert_to_DER_cert(output_cert.read_text().split("-----END CERTIFICATE-----")[0] + "-----END CERTIFICATE-----\n")
    print("Certificate SHA-256:", hashlib.sha256(der).hexdigest())


if __name__ == "__main__":
    main()
