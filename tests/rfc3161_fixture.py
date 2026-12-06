"""Synthetic RFC 3161 fixture builder using the OpenSSL CLI.

Creates a private test CA, a TSA end-entity certificate with critical
timeStamping EKU, a locally signed CRL and a genuine CMS TimeStampToken.
Never use these test keys or certificates as production trust anchors.
"""
from __future__ import annotations

from pathlib import Path
import shutil
import subprocess

from asn1crypto import tsp


def create_genuine_openssl_timestamp(directory: Path, payload: bytes, *, precomputed_sha256: bool = False) -> tuple[bytes, bytes, bytes]:
    openssl = shutil.which("openssl")
    if openssl is None:
        raise RuntimeError("OpenSSL executable is required for the genuine RFC 3161 fixture")
    root_key, root_cert = directory / "root.key", directory / "root.pem"
    tsa_key, tsa_csr, tsa_cert = directory / "tsa.key", directory / "tsa.csr", directory / "tsa.pem"
    root_der, crl_der = directory / "root.der", directory / "tsa.crl.der"
    data, query = directory / "archive.bin", directory / "request.tsq"
    response, tsa_config = directory / "response.tsr", directory / "tsa.cnf"
    ca_config = directory / "ca.cnf"
    (directory / "newcerts").mkdir()
    (directory / "index.txt").write_text("", encoding="ascii")
    (directory / "ca_serial").write_text("1000\n", encoding="ascii")
    (directory / "crlnumber").write_text("1000\n", encoding="ascii")
    (directory / "ts_serial").write_text("01\n", encoding="ascii")
    data.write_bytes(payload)
    subprocess.run([
        openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes",
        "-keyout", str(root_key), "-out", str(root_cert), "-days", "2",
        "-subj", "/CN=GILTS Synthetic Root CA",
        "-addext", "basicConstraints=critical,CA:TRUE",
        "-addext", "keyUsage=critical,keyCertSign,cRLSign",
        "-addext", "subjectKeyIdentifier=hash",
    ], check=True, capture_output=True)
    subprocess.run([
        openssl, "req", "-new", "-newkey", "rsa:2048", "-nodes",
        "-keyout", str(tsa_key), "-out", str(tsa_csr),
        "-subj", "/CN=GILTS Synthetic TSA",
    ], check=True, capture_output=True)
    ca_config.write_text(
        "[ ca ]\ndefault_ca = CA_default\n[ CA_default ]\n"
        f"dir = {directory}\ndatabase = $dir/index.txt\nnew_certs_dir = $dir/newcerts\n"
        "certificate = $dir/root.pem\nprivate_key = $dir/root.key\n"
        "serial = $dir/ca_serial\ncrlnumber = $dir/crlnumber\n"
        "default_md = sha256\ndefault_days = 2\ndefault_crl_days = 2\n"
        "policy = policy_any\nunique_subject = no\n"
        "[ policy_any ]\ncommonName = supplied\n"
        "[ tsa_ext ]\nbasicConstraints = critical,CA:FALSE\n"
        "keyUsage = critical,digitalSignature\n"
        "extendedKeyUsage = critical,timeStamping\n"
        "subjectKeyIdentifier = hash\nauthorityKeyIdentifier = keyid,issuer\n"
        "crlDistributionPoints = URI:http://example.invalid/tsa.crl\n",
        encoding="ascii",
    )
    subprocess.run([openssl, "ca", "-batch", "-config", str(ca_config),
                    "-extensions", "tsa_ext", "-in", str(tsa_csr),
                    "-out", str(tsa_cert)], check=True, capture_output=True)
    crl_pem = directory / "tsa.crl.pem"
    subprocess.run([openssl, "ca", "-gencrl", "-config", str(ca_config),
                    "-out", str(crl_pem)], check=True, capture_output=True)
    subprocess.run([openssl, "x509", "-in", str(root_cert), "-outform", "DER",
                    "-out", str(root_der)], check=True, capture_output=True)
    subprocess.run([openssl, "crl", "-in", str(crl_pem), "-outform", "DER",
                    "-out", str(crl_der)], check=True, capture_output=True)
    tsa_config.write_text(
        "[ tsa ]\ndefault_tsa = tsa_config1\n[ tsa_config1 ]\n"
        f"dir = {directory}\nserial = $dir/ts_serial\ncrypto_device = builtin\n"
        "signer_cert = $dir/tsa.pem\ncerts = $dir/root.pem\n"
        "signer_key = $dir/tsa.key\nsigner_digest = sha256\n"
        "default_policy = 1.2.3.4.1\ndigests = sha256\n"
        "accuracy = secs:1\nordering = yes\ntsa_name = yes\ness_cert_id_chain = no\n",
        encoding="ascii",
    )
    if precomputed_sha256:
        if len(payload) != 32:
            raise ValueError("precomputed SHA-256 input must be exactly 32 bytes")
        query_command = [openssl, "ts", "-query", "-digest", payload.hex(),
                         "-sha256", "-cert", "-out", str(query)]
    else:
        query_command = [openssl, "ts", "-query", "-data", str(data), "-sha256",
                         "-cert", "-out", str(query)]
    subprocess.run(query_command, check=True, capture_output=True)
    subprocess.run([openssl, "ts", "-reply", "-queryfile", str(query),
                    "-config", str(tsa_config), "-out", str(response)],
                   check=True, capture_output=True)
    token = tsp.TimeStampResp.load(response.read_bytes())["time_stamp_token"]
    return token.dump(), root_der.read_bytes(), crl_der.read_bytes()
