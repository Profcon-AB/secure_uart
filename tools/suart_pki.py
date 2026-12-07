#!/usr/bin/env python3
"""DEVELOPMENT/TEST PKI for secure_uart commissioning (commissioning.md §1).

Production signs with the root CA in a YubiHSM 2 and each site's sub CA in an
ATECC608; this tool keeps all keys as PEM files in one directory and must
never be used for real units.

    suart_pki.py init DIR [--site-serial HEX16]
        root.pem, root_pub.bin (64 B X|Y), site.pem, site.cert (106 B, by root)
    suart_pki.py issue DIR --role master|slave --serial HEX16 \
                       (--csr CSR | --pub HEX128 | --key PEM | --new-key PEM) \
                       -o CHAIN.bin
        device cert by the site CA + the site's cert: a 212-byte chain.
        --csr takes a PKCS#10 request (PEM or DER) and certifies its key once
        its self-signature verifies: for a claudius master, the CSR SIOXNET
        function 60 returns for the ATECC608 slot 0 key (pysiox
        SioxNetAuto.get_csr(), full access), so no shell is needed.
        --pub takes the 64-byte X|Y public key as is (no proof the holder has
        the private key); --new-key generates and writes a new private key.
    suart_pki.py fixture DIR OUT.c
        C fixture for SECURE_UART_SIM_SLAVE / native_sim: root public key, a
        slave key + chain and a master key + chain (issued here if missing)

Then otp_blob.py suart root_pub.bin master_chain.bin suart.bin builds the
otp_partition image (apps/claudius/scripts/otp_blob.py).

Certificate: serial(8) | role(1) | pubkey(33, compressed) | sig(64, r|s),
sig = ECDSA-P256(issuer, SHA-256(serial | role | pubkey)).
"""
import argparse
import os
import sys

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

ROLES = {"sub_ca": 1, "master": 2, "slave": 3}
CURVE = ec.SECP256R1()


def load_key(path):
    with open(path, "rb") as f:
        return serialization.load_pem_private_key(f.read(), None)


def save_key(key, path):
    with open(path, "wb") as f:
        f.write(key.private_bytes(serialization.Encoding.PEM,
                                  serialization.PrivateFormat.PKCS8,
                                  serialization.NoEncryption()))


def compressed(pub):
    return pub.public_bytes(serialization.Encoding.X962,
                            serialization.PublicFormat.CompressedPoint)


def raw_xy(pub):
    return pub.public_bytes(serialization.Encoding.X962,
                            serialization.PublicFormat.UncompressedPoint)[1:]


def serial_bytes(text):
    b = bytes.fromhex(text)
    if len(b) != 8:
        sys.exit("serial must be 8 bytes (16 hex digits)")
    return b


def cert(issuer, serial, role, pub):
    tbs = serial + bytes([ROLES[role]]) + compressed(pub)
    r, s = decode_dss_signature(issuer.sign(tbs, ec.ECDSA(hashes.SHA256())))
    return tbs + r.to_bytes(32, "big") + s.to_bytes(32, "big")


def cmd_init(a):
    os.makedirs(a.dir, exist_ok=True)
    root = ec.generate_private_key(CURVE)
    site = ec.generate_private_key(CURVE)
    save_key(root, os.path.join(a.dir, "root.pem"))
    save_key(site, os.path.join(a.dir, "site.pem"))
    with open(os.path.join(a.dir, "root_pub.bin"), "wb") as f:
        f.write(raw_xy(root.public_key()))
    with open(os.path.join(a.dir, "site.cert"), "wb") as f:
        f.write(cert(root, serial_bytes(a.site_serial), "sub_ca", site.public_key()))
    print(f"dev PKI in {a.dir}")


def issue_chain(d, role, serial, pub):
    site = load_key(os.path.join(d, "site.pem"))
    with open(os.path.join(d, "site.cert"), "rb") as f:
        site_cert = f.read()
    return cert(site, serial, role, pub) + site_cert


def csr_pub(path):
    from cryptography import x509

    with open(path, "rb") as f:
        data = f.read()
    try:
        csr = (x509.load_pem_x509_csr(data) if b"-----BEGIN" in data
               else x509.load_der_x509_csr(data))
    except ValueError as e:
        sys.exit(f"{path}: not a CSR: {e}")
    if not csr.is_signature_valid:
        sys.exit(f"{path}: CSR signature doesn't verify")
    pub = csr.public_key()
    if not isinstance(pub, ec.EllipticCurvePublicKey) or pub.curve.name != CURVE.name:
        sys.exit(f"{path}: CSR key is not P-256")
    print(f"CSR {csr.subject.rfc4514_string()}: key {raw_xy(pub).hex()}")
    return pub


def cmd_issue(a):
    if a.csr:
        pub = csr_pub(a.csr)
    elif a.pub:
        xy = bytes.fromhex(a.pub)
        if len(xy) != 64:
            sys.exit("--pub must be 64 bytes X|Y")
        pub = ec.EllipticCurvePublicKey.from_encoded_point(CURVE, b"\x04" + xy)
    elif a.key:
        pub = load_key(a.key).public_key()
    else:
        key = ec.generate_private_key(CURVE)
        save_key(key, a.new_key)
        pub = key.public_key()
    chain = issue_chain(a.dir, a.role, serial_bytes(a.serial), pub)
    with open(a.output, "wb") as f:
        f.write(chain)
    print(f"{a.role} chain ({len(chain)} B) -> {a.output}")


def c_array(name, data):
    rows = [", ".join(f"0x{b:02x}" for b in data[i:i + 12]) for i in range(0, len(data), 12)]
    return f"const uint8_t {name}[{len(data)}] = {{\n\t" + ",\n\t".join(rows) + ",\n};\n"


def priv_bytes(key):
    return key.private_numbers().private_value.to_bytes(32, "big")


def fixture_key(d, name, role, serial):
    path = os.path.join(d, f"{name}.pem")
    if not os.path.exists(path):
        save_key(ec.generate_private_key(CURVE), path)
    key = load_key(path)
    return key, issue_chain(d, role, serial, key.public_key())


def cmd_fixture(a):
    with open(os.path.join(a.dir, "root_pub.bin"), "rb") as f:
        root_pub = f.read()
    slave, slave_chain = fixture_key(a.dir, "sim_slave", "slave", bytes.fromhex("5300000000000001"))
    master, master_chain = fixture_key(a.dir, "sim_master", "master", bytes.fromhex("4d00000000000001"))
    with open(a.output, "w") as f:
        f.write("/*\n * TEST ONLY: secure_uart development PKI, made by\n"
                " * third_party/secure_uart/tools/suart_pki.py fixture. Never trusted by a\n"
                " * production unit (its root key is in otp_partition, not this one).\n"
                " *\n * SPDX-License-Identifier: Private\n */\n\n"
                "#include \"suart_fixture.h\"\n\n")
        f.write(c_array("suart_fixture_root_pub", root_pub) + "\n")
        f.write(c_array("suart_fixture_slave_priv", priv_bytes(slave)) + "\n")
        f.write(c_array("suart_fixture_slave_chain", slave_chain) + "\n")
        f.write(c_array("suart_fixture_master_priv", priv_bytes(master)) + "\n")
        f.write(c_array("suart_fixture_master_chain", master_chain))
    print(f"fixture -> {a.output}")


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    pi = sub.add_parser("init")
    pi.add_argument("dir")
    pi.add_argument("--site-serial", default="5100000000000001")
    ps = sub.add_parser("issue")
    ps.add_argument("dir")
    ps.add_argument("--role", choices=["master", "slave"], required=True)
    ps.add_argument("--serial", required=True)
    g = ps.add_mutually_exclusive_group(required=True)
    g.add_argument("--csr")
    g.add_argument("--pub")
    g.add_argument("--key")
    g.add_argument("--new-key")
    ps.add_argument("-o", "--output", required=True)
    pf = sub.add_parser("fixture")
    pf.add_argument("dir")
    pf.add_argument("output")
    a = p.parse_args()
    {"init": cmd_init, "issue": cmd_issue, "fixture": cmd_fixture}[a.cmd](a)


if __name__ == "__main__":
    main()
