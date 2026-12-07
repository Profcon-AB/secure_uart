#!/usr/bin/env python3
"""TEST ONLY: a secure_uart slave on a PC serial port, for trying the master's
SIOX UART link (claudius: CONFIG_SECURE_UART_LINK_SIOX) without slave hardware.

    suart_slave.py PORT [--pki DIR] [--baud 4800] [--serial HEX16] [--status HEX]
                        [--enquiry TEXT] [--enquiry-ext LINE|LINE|LINE]

PORT is the master's SIOX UART as seen from the PC: on the H747 Discovery the
"SIOX" USB CDC ACM port, on native_sim the pty it prints (siox_uart). A real
SIOX bus echoes every byte back to the master, which checks it; --echo does
that here (on by default for a /dev/pts pty, i.e. native_sim; a USB CDC ACM
port has no echo). The
slave's key is generated (DIR/pc_slave.pem) and certified by the dev PKI's
site CA (tools/suart_pki.py init DIR) on first use.

The push button is the keyboard: it starts held; Enter toggles it. Without a
terminal (stdin not a tty) it stays held.

Implements commissioning.md (HELLO -> RESPONSE, CONFIRM -> COMMIT_ACK,
COMMIT_CONFIRM -> commissioned) and afterwards the uart_simple slave
(READ -> STATUS, CMD -> ACK, ANNOUNCE, REQUEST -> REPLY: the enquiry with the
--enquiry or --enquiry-ext text, and RAM/EEPROM parameter reads and writes
on tables in RAM, all parameters 0..0xFFFF, 0 at start but RAM 0x20 = the
--status word), independently of the C code: a run
against the master also checks the two agree on the wire format.
"""
import argparse
import os
import select
import struct
import sys
import time

import serial
from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import (decode_dss_signature,
                                                             encode_dss_signature)
from cryptography.hazmat.primitives.ciphers.aead import AESCCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import suart_pki  # noqa: E402

SOF = 0x7E
BCAST = 0xFF
T_READ, T_STATUS, T_CMD, T_ACK = 0, 1, 2, 3
NONCE_ANNOUNCE, NONCE_COMMIT_ACK, NONCE_COMMIT_CONFIRM = 4, 5, 6
NONCE_REQUEST, NONCE_REPLY = 7, 8
OP_ENQUIRY, OP_ENQUIRY_EXT, OP_RAM_READ, OP_EEPROM_READ, OP_RAM_WRITE, OP_EEPROM_WRITE = range(6)
REQ_OK, REQ_REFUSED, REQ_UNSUPPORTED = 0, 1, 2
MAX_BODY = 63
MAX_READ_COUNT = (MAX_BODY - 1) // 2
MSG_HELLO, MSG_RESPONSE, MSG_CONFIRM = 1, 2, 3
ROLE_SUB_CA, ROLE_MASTER, ROLE_SLAVE = 1, 2, 3
CHUNK = 60
SEQ_WINDOW, LOOKAHEAD = 8, 2
CURVE = ec.SECP256R1()
T_MAX = 120.0


def crc16(data):
    crc = 0xFFFF
    for b in data:
        crc ^= b << 8
        for _ in range(8):
            crc = ((crc << 1) ^ 0x1021) & 0xFFFF if crc & 0x8000 else (crc << 1) & 0xFFFF
    return crc


def ctrl(t, n):
    return (t << 6) | n


def plain_frame(addr, t, body):
    hdr = bytes([addr, ctrl(t, len(body))]) + body
    return bytes([SOF]) + hdr + struct.pack(">H", crc16(hdr))


def frame_len(hdr):
    t, bl = hdr[2] >> 6, hdr[2] & 0x3F
    if t == T_READ and hdr[1] == BCAST:
        trailer = 2
    elif t == T_READ:
        trailer = 2 if bl == 0 else 4
    elif t == T_STATUS:
        trailer = 2
    else:
        trailer = 4
    return 3 + bl + trailer


def nonce(t, addr, epoch, seq):
    return bytes([t, addr]) + struct.pack("<II", epoch, seq) + b"\0\0\0"


def ccm(key):
    return AESCCM(key, tag_length=4)


def pub_from_compressed(b):
    return ec.EllipticCurvePublicKey.from_encoded_point(CURVE, b)


def verify(pub, msg, sig):
    der = encode_dss_signature(int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big"))
    try:
        pub.verify(der, msg, ec.ECDSA(hashes.SHA256()))
        return True
    except InvalidSignature:
        return False


def sign(key, msg):
    r, s = decode_dss_signature(key.sign(msg, ec.ECDSA(hashes.SHA256())))
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def chain_verify(root_pub, chain, role):
    """device cert | sub-CA cert -> (serial, device public key) or None"""
    dev, ca = chain[:106], chain[106:]
    if dev[8] != role or ca[8] != ROLE_SUB_CA:
        return None
    try:
        ca_pub = pub_from_compressed(ca[9:42])
        dev_pub = pub_from_compressed(dev[9:42])
    except ValueError:
        return None
    if not verify(root_pub, ca[:42], ca[42:]) or not verify(ca_pub, dev[:42], dev[42:]):
        return None
    return dev[:8], dev_pub


def compressed(pub):
    return pub.public_bytes(serialization.Encoding.X962, serialization.PublicFormat.CompressedPoint)


class Slave:
    def __init__(self, port, pki, serial_hex, status, baud=4800, ident=b"", ident_ext=b""):
        self.port = port
        self.ident, self.ident_ext = ident, ident_ext
        self.ram, self.eeprom = {}, {}
        if len(status) >= 2:
            self.ram[0x20] = int.from_bytes(status[:2], "little")
        self.baud = baud
        with open(os.path.join(pki, "root_pub.bin"), "rb") as f:
            self.root = ec.EllipticCurvePublicKey.from_encoded_point(CURVE, b"\x04" + f.read())
        key_path = os.path.join(pki, "pc_slave.pem")
        if not os.path.exists(key_path):
            suart_pki.save_key(ec.generate_private_key(CURVE), key_path)
        self.key = suart_pki.load_key(key_path)
        self.chain = suart_pki.issue_chain(pki, "slave", bytes.fromhex(serial_hex),
                                           self.key.public_key())
        self.status = status
        self.button = True
        self.state = "armed"
        self.t_armed = time.monotonic()
        self.rx = {}
        # after commissioning (RAM only, like the sim slave)
        self.addr = None
        self.k = None
        self.epoch = 0
        self.last_seq = 0
        self.seq_valid = False
        self.pending_ack = None

    def log(self, text):
        print(f"[slave] {text}", flush=True)

    def send(self, frame):
        # At the bus's pace (8E1: 11 bits a byte): a USB CDC ACM port would
        # otherwise deliver a whole RESPONSE at once, more than the master's
        # 100-byte SIOX receive buffer holds
        self.port.write(frame)
        self.port.flush()
        time.sleep(len(frame) * 11 / self.baud)

    # ---- button --------------------------------------------------------

    def toggle_button(self):
        self.button = not self.button
        if self.button:
            self.state, self.t_armed = "armed", time.monotonic()
            self.log("button HELD: armed (LED blinking)")
        else:
            self.log("button released" + (": aborted" if self.state not in ("armed", "success", "locked") else ""))
            self.state = "idle"
            self.wipe()

    def poll(self):
        if self.state in ("armed", "wait_confirm", "wait_commit_confirm") and \
                time.monotonic() - self.t_armed > T_MAX:
            self.log("T_max: aborted until the button is released")
            self.state = "locked"
            self.wipe()

    def wipe(self):
        self.rx = {}
        for a in ("nonce_m", "nonce_s", "em_pub", "es_pub", "master_pub", "pending", "c_addr", "c_epoch"):
            self.__dict__.pop(a, None)

    # ---- frames --------------------------------------------------------

    def on_frame(self, f):
        self.poll()
        addr, t, bl = f[1], f[2] >> 6, f[2] & 0x3F
        if addr == BCAST and t == T_READ:
            if crc16(f[1:-2]) != struct.unpack(">H", f[-2:])[0]:
                return
            if self.state in ("armed", "wait_confirm", "wait_commit_confirm"):
                self.on_comm_body(f[3:3 + bl])
            return
        if self.state == "wait_commit_confirm" and addr == self.c_addr and t == T_ACK and bl == 0:
            self.on_commit_confirm(f)
            return
        if self.k is not None and addr == self.addr:
            if t == T_READ:
                self.on_read(f)
            elif t == T_CMD:
                self.on_cmd(f)

    def on_comm_body(self, body):
        msg, idx, total, chunk = body[0], body[1], body[2], body[3:]
        if msg not in (MSG_HELLO, MSG_CONFIRM):
            return
        if msg == MSG_CONFIRM and self.state == "armed":
            return
        r = self.rx.setdefault(msg, {"next": 0, "data": b""})
        if idx == 0:
            r["next"], r["data"] = 0, b""
        if idx != r["next"]:
            r["next"], r["data"] = -1, b""
            return
        r["data"] += chunk
        r["next"] += 1
        if r["next"] < total:
            return
        data = r["data"]
        del self.rx[msg]
        if msg == MSG_HELLO and len(data) == 258:
            self.on_hello(data)
        elif msg == MSG_CONFIRM and len(data) == 64:
            self.on_confirm(data)

    def transcript(self, role):
        return (bytes([role]) + self.em_pub + self.es_pub + self.nonce_m + self.nonce_s +
                bytes([self.c_addr]) + struct.pack("<I", self.c_epoch))

    def on_hello(self, m):
        self.wipe()
        self.state = "armed"
        nonce_m, em_pub, addr = m[:8], m[8:41], m[41]
        epoch = struct.unpack("<I", m[42:46])[0]
        got = chain_verify(self.root, m[46:258], ROLE_MASTER)
        if got is None:
            self.log("HELLO with a master chain that doesn't verify: ignored")
            return
        if addr == BCAST:
            return
        serial_m, self.master_pub = got
        self.log(f"HELLO from master {serial_m.hex()}: addr {addr}, epoch {epoch}")
        self.nonce_m, self.em_pub, self.c_addr, self.c_epoch = nonce_m, em_pub, addr, epoch
        es = ec.generate_private_key(CURVE)
        self.es_pub = compressed(es.public_key())
        self.nonce_s = os.urandom(8)
        z = es.exchange(ec.ECDH(), pub_from_compressed(em_pub))
        del es
        self.pending = HKDF(hashes.SHA256(), 16, nonce_m + self.nonce_s,
                            b"uart_simple" + bytes([addr])).derive(z)
        sig = sign(self.key, self.transcript(ROLE_SLAVE))
        out = self.nonce_s + self.es_pub + self.chain + sig
        total = (len(out) + CHUNK - 1) // CHUNK
        for i in range(total):
            self.send(plain_frame(BCAST, T_READ, bytes([MSG_RESPONSE, i, total]) +
                                  out[i * CHUNK:(i + 1) * CHUNK]))
        self.state = "wait_confirm"
        self.log("RESPONSE sent")

    def commit_frame(self, confirm):
        hdr = bytes([self.c_addr, ctrl(T_ACK, 0)])
        n = nonce(NONCE_COMMIT_CONFIRM if confirm else NONCE_COMMIT_ACK, self.c_addr,
                  self.c_epoch, 1 if confirm else 0)
        return bytes([SOF]) + hdr, n

    def on_confirm(self, sig):
        if not verify(self.master_pub, self.transcript(ROLE_MASTER), sig):
            self.log("CONFIRM signature bad: discarded")
            self.wipe()
            self.state = "armed"
            return
        head, n = self.commit_frame(False)
        self.send(head + ccm(self.pending).encrypt(n, b"", head[1:]))
        self.state = "wait_commit_confirm"
        self.log("CONFIRM good: COMMIT_ACK sent")

    def on_commit_confirm(self, f):
        head, n = self.commit_frame(True)
        try:
            ccm(self.pending).decrypt(n, f[3:7], f[1:3])
        except InvalidTag:
            self.log("COMMIT_CONFIRM tag bad")
            return
        self.addr, self.k, self.epoch = self.c_addr, self.pending, self.c_epoch
        self.last_seq, self.seq_valid = 0, True
        self.wipe()
        self.state = "success"
        self.log(f"COMMISSIONED as {self.addr} in epoch {self.epoch} (LED solid): "
                 "press Enter to release the button")

    # ---- uart_simple ---------------------------------------------------

    def enter_epoch(self, epoch, seq):
        if epoch != self.epoch:
            self.log(f"epoch {self.epoch} -> {epoch}")
        self.epoch, self.last_seq, self.seq_valid = epoch, seq, True

    def on_read(self, f):
        bl = f[2] & 0x3F
        if bl == 0:
            if crc16(f[1:-2]) != struct.unpack(">H", f[-2:])[0]:
                return
        elif bl == 8:
            epoch, seq = struct.unpack("<II", f[3:11])
            if epoch <= self.epoch:
                return
            try:
                ccm(self.k).decrypt(nonce(NONCE_ANNOUNCE, self.addr, epoch, seq), f[11:15], f[1:11])
            except InvalidTag:
                return
            self.enter_epoch(epoch, seq)
        elif bl >= 9:
            self.on_request(f)
            return
        else:
            return
        self.snap = self.status
        self.send(plain_frame(self.addr, T_STATUS, self.snap))
        self.log(f"READ -> STATUS {self.snap.hex() or '(empty)'}")

    def seq_acceptable(self, epoch, seq):
        """The window a CMD is searched in, for an ENQUIRY that names its (epoch, SEQ)"""
        if epoch == self.epoch:
            return self.seq_valid and self.last_seq < seq <= self.last_seq + SEQ_WINDOW
        return self.epoch < epoch <= self.epoch + LOOKAHEAD and 1 <= seq <= SEQ_WINDOW

    def on_request(self, f):
        bl = f[2] & 0x3F
        epoch, seq = struct.unpack("<II", f[3:11])
        op = f[11]
        if not self.seq_acceptable(epoch, seq):
            self.log(f"REQUEST refused (epoch {epoch}, SEQ {seq})")
            return
        try:
            args = ccm(self.k).decrypt(nonce(NONCE_REQUEST, self.addr, epoch, seq),
                                       f[12:3 + bl + 4], f[1:12])
        except InvalidTag:
            self.log("REQUEST rejected (tag)")
            return
        self.enter_epoch(epoch, seq)
        data, what = self.do_request(op, args)
        data = data[:MAX_BODY]
        rctl = ctrl(T_ACK, len(data))
        reply = ccm(self.k).encrypt(nonce(NONCE_REPLY, self.addr, epoch, seq), data,
                                    bytes([self.addr, rctl, op]))
        self.send(bytes([SOF, self.addr, rctl]) + reply)
        self.log(f"REQUEST {what} (epoch {epoch}, SEQ {seq})")

    def do_request(self, op, args):
        """(reply data, log text) for a REQUEST"""
        if op in (OP_ENQUIRY, OP_ENQUIRY_EXT):
            text = self.ident_ext if op == OP_ENQUIRY_EXT else self.ident
            kind = "extended enquiry" if op == OP_ENQUIRY_EXT else "enquiry"
            return text, f"{kind} -> {text[:MAX_BODY]!r}"
        if op in (OP_RAM_READ, OP_EEPROM_READ) and len(args) == 3 and 1 <= args[2] <= MAX_READ_COUNT:
            table, name = (self.ram, "RAM") if op == OP_RAM_READ else (self.eeprom, "EEPROM")
            param, count = struct.unpack("<H", args[:2])[0], args[2]
            if param + count > 0x10000:
                return bytes([REQ_REFUSED]), f"{name} read ${param:04x} x{count} -> refused"
            vals = [table.get(param + i, 0) for i in range(count)]
            return (bytes([REQ_OK]) + b"".join(struct.pack("<H", v) for v in vals),
                    f"{name} read ${param:04x} x{count} -> " + " ".join(f"{v:04x}" for v in vals))
        if op in (OP_RAM_WRITE, OP_EEPROM_WRITE) and len(args) == 4:
            param, value = struct.unpack("<HH", args)
            if op == OP_RAM_WRITE:
                self.ram[param] = value
                return bytes([REQ_OK]), f"RAM write ${param:04x} = {value:04x}"
            # As a SIOX memory write: the EEPROM parameter and its RAM copy
            self.eeprom[param] = self.ram[param] = value
            return bytes([REQ_OK]), f"EEPROM write ${param:04x} = {value:04x} (and RAM)"
        return bytes([REQ_UNSUPPORTED]), f"OP {op} {args.hex()} -> unsupported"

    def on_cmd(self, f):
        bl = f[2] & 0x3F
        if not hasattr(self, "snap"):
            return
        aad = bytes([self.addr, f[2], len(self.snap)]) + self.snap
        ct, tag = f[3:3 + bl], f[3 + bl:3 + bl + 4]
        for k in range(LOOKAHEAD + 1):
            if k == 0 and not self.seq_valid:
                continue
            base = self.last_seq if k == 0 else 0
            for i in range(1, SEQ_WINDOW + 1):
                ep, seq = self.epoch + k, base + i
                try:
                    cmd = ccm(self.k).decrypt(nonce(T_CMD, self.addr, ep, seq), ct + tag, aad)
                except InvalidTag:
                    continue
                self.enter_epoch(ep, seq)
                snap = self.snap
                del self.snap
                result = 0 if self.status == snap else 1
                actl = ctrl(T_ACK, 1)
                ack_aad = bytes([self.addr, actl, len(snap)]) + snap + bytes([len(cmd)]) + cmd
                ack = ccm(self.k).encrypt(nonce(T_ACK, self.addr, ep, seq), bytes([result]), ack_aad)
                self.send(bytes([SOF, self.addr, actl]) + ack)
                word = f" = 0x{int.from_bytes(cmd, 'little'):04x}" if len(cmd) == 2 else ""
                self.log(f"CMD {cmd.hex() or '(empty)'}{word} (epoch {ep}, SEQ {seq}) -> ACK result {result}")
                return
        self.log("CMD rejected (no matching key/epoch/SEQ)")


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("port")
    p.add_argument("--pki", default=os.path.join(here, "dev_pki"))
    p.add_argument("--baud", type=int, default=4800)
    p.add_argument("--serial", default="5300000000000002", help="slave serial, 16 hex digits")
    p.add_argument("--status", default="0012",
                   help="STATUS bytes, hex. For a claudius DAP module the status word 0x20 little-endian "
                        "(SC3: 0x1F then 0x20, 4 bytes); default 0012 = 0x1200, RDNORMAL | damper 1 open")
    p.add_argument("--enquiry", default="PC slave",
                   help="the basic SIOX enquiry text (one line)")
    p.add_argument("--enquiry-ext", default=None,
                   help="the extended enquiry: lines separated by |, sent NUL separated "
                        "(default: --enquiry|secure_uart test|S/N <serial>); cut to 63 bytes")
    p.add_argument("--echo", action=argparse.BooleanOptionalAction, default=None,
                   help="echo the master's bytes like the bus (default: on for /dev/pts)")
    a = p.parse_args()
    echo = a.echo if a.echo is not None else a.port.startswith("/dev/pts/")

    port = serial.Serial(a.port, a.baud, parity=serial.PARITY_EVEN, timeout=0.002)
    ext = a.enquiry_ext if a.enquiry_ext is not None else f"{a.enquiry}|secure_uart test|S/N {a.serial}"
    slave = Slave(port, a.pki, a.serial, bytes.fromhex(a.status), a.baud,
                  a.enquiry.encode(), ext.replace("|", "\0").encode())
    tty = sys.stdin.isatty()
    slave.log(f"serial {a.serial} on {a.port}; button HELD (armed)" +
              ("; Enter toggles it" if tty else ""))

    buf = b""
    last = time.monotonic()
    while True:
        if tty and select.select([sys.stdin], [], [], 0)[0]:
            sys.stdin.readline()
            slave.toggle_button()
        slave.poll()
        try:
            data = port.read(max(1, port.in_waiting))
        except (serial.SerialException, OSError):
            # USB re-enumeration (board reset, cable): reopen, keep our state
            # like a slave whose bus was cut for a moment
            slave.log("port gone, waiting for it to come back")
            port.close()
            while True:
                time.sleep(0.5)
                try:
                    port = serial.Serial(a.port, a.baud, parity=serial.PARITY_EVEN, timeout=0.002)
                    break
                except (serial.SerialException, OSError):
                    pass
            slave.port, buf = port, b""
            slave.log("port back")
            continue
        now = time.monotonic()
        if not data:
            if buf and now - last > 0.05:
                buf = b""      # a gap ends any partial frame
            continue
        if echo:
            port.write(data)   # the bus echo the master checks byte by byte
        last = now
        buf += data
        while buf:
            i = buf.find(bytes([SOF]))
            if i < 0:
                buf = b""
                break
            buf = buf[i:]
            if len(buf) < 3:
                break
            n = frame_len(buf)
            if len(buf) < n:
                break
            frame, buf = buf[:n], buf[n:]
            slave.on_frame(frame)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        pass
