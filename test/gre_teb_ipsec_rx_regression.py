#!/usr/bin/env python3
"""
Isolated regression test for VPP 26.02 GRE TEB + IPsec tunnel protect RX path.

Tests against an extracted VPP rootfs inside an unshared mount/net namespace
(or directly against the chroot rootfs) using synthetic test-only keys:

  1. Positive (tunnel-mode SA protecting L2 GRE TEB, IPv4 NOT enabled on gre0):
     Encrypted outer ESP -> ipsec4-tun-input -> esp4-decrypt-tun ->
     ip4-input-no-checksum -> ip4-lookup -> ip4-local -> gre4-input ->
     ethernet-input -> l2-input -> loop1 (BVI) -> ip4-icmp-echo-request
     (NO ip4-not-enabled drop; gre0 keeps ip4-not-enabled in ip4-unicast).
     Also verifies bidirectional reply encrypts via esp4-encrypt-tun back to pg0.
  2. Positive (transport-mode SA protecting L2 GRE TEB, 6.4.32 compatibility):
     Encrypted transport ESP -> ipsec4-tun-input -> esp4-decrypt-tun ->
     l2-input -> loop3 (BVI) -> ip4-icmp-echo-request.
  3. Negative (cross-tunnel spoofing: valid tunnel-mode SA for gre0 carrying
     inner tunnel IP header belonging to gre2):
     Must drop at esp4-decrypt-tun with "no tunnel protocol", never reach
     gre4-input or loop4.
  4. Negative (wrong SPI / unknown SA):
     Must drop/punt at ipsec4-tun-input ("no matching tunnel"), never reach
     esp4-decrypt-tun or gre4-input.
  5. Negative (protected gre0 admin-down):
     Must drop at ipsec4-tun-input ("disabled"), then recover once gre0 is up.
  6. Negative (malformed non-IP inner protocol GRE directly inside tunnel-mode
     is_protect SA):
     Must drop at esp4-decrypt-tun ("no tunnel protocol"), never reach l2-input.

Usage:
  sudo python3 test/gre_teb_ipsec_rx_regression.py --root <extracted_rootfs> [--expect-baseline-fail]
"""

import argparse
import hashlib
import hmac
import os
import re
import socket
import struct
import subprocess
import sys
import tempfile
import time

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


def ip4_checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    s = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return (~s) & 0xFFFF


def build_ip4(src: str, dst: str, proto: int, payload: bytes, ttl: int = 64, ident: int = 0x1234) -> bytes:
    total_len = 20 + len(payload)
    hdr = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        total_len,
        ident,
        0,
        ttl,
        proto,
        0,
        socket.inet_aton(src),
        socket.inet_aton(dst),
    )
    csum = ip4_checksum(hdr)
    hdr = hdr[:10] + struct.pack("!H", csum) + hdr[12:]
    return hdr + payload


def build_icmp_echo(ident: int, seq: int, payload: bytes = b"gre-teb-rx-test!") -> bytes:
    hdr = struct.pack("!BBHHH", 8, 0, 0, ident, seq)
    csum = ip4_checksum(hdr + payload)
    return struct.pack("!BBHHH", 8, 0, csum, ident, seq) + payload


def build_eth(dst_mac: str, src_mac: str, ethertype: int, payload: bytes) -> bytes:
    dst = bytes.fromhex(dst_mac.replace(":", ""))
    src = bytes.fromhex(src_mac.replace(":", ""))
    return dst + src + struct.pack("!H", ethertype) + payload


def build_gre_teb(inner_eth: bytes) -> bytes:
    # Standard 4-byte GRE header: flags/ver=0, protocol=0x6558 (TEB)
    return struct.pack("!HH", 0x0000, 0x6558) + inner_eth


def build_esp_aes_cbc_sha256_128(
    spi: int,
    seq: int,
    next_header: int,
    plaintext: bytes,
    enc_key: bytes,
    auth_key: bytes,
    iv: bytes,
) -> bytes:
    # RFC 4303 padding: (len(plaintext) + pad_len + 2) % 16 == 0
    block_size = 16
    rem = (len(plaintext) + 2) % block_size
    pad_len = (block_size - rem) % block_size
    padding = bytes(range(1, pad_len + 1))
    padded = plaintext + padding + struct.pack("!BB", pad_len, next_header)
    encryptor = Cipher(algorithms.AES(enc_key), modes.CBC(iv)).encryptor()
    ciphertext = encryptor.update(padded) + encryptor.finalize()
    esp_body = struct.pack("!II", spi, seq) + iv + ciphertext
    icv = hmac.new(auth_key, esp_body, hashlib.sha256).digest()[:16]
    return esp_body + icv


def write_pcap(path: str, frames: list[bytes]) -> None:
    # Global header: magic, major=2, minor=4, thiszone=0, sigfigs=0, snaplen=65535, network=1 (Ethernet)
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for idx, frame in enumerate(frames):
            f.write(struct.pack("<IIII", 1700000000 + idx, 0, len(frame), len(frame)))
            f.write(frame)


class VppSandbox:
    def __init__(self, root: str):
        self.root = os.path.abspath(root)
        self.sock_in_root = "/run/vpp-gre-rx-test.sock"
        self.conf_in_root = "/tmp/vpp-gre-rx-test.conf"
        self.pcap_dir_in_root = "/tmp/vpp-gre-rx-pcaps"
        self.proc = None

    def start(self) -> None:
        os.makedirs(self.root + self.pcap_dir_in_root, exist_ok=True)
        os.makedirs(self.root + "/run", exist_ok=True)
        sock_host = self.root + self.sock_in_root
        if os.path.exists(sock_host):
            os.unlink(sock_host)

        conf = f"""unix {{
  nodaemon
  cli-listen {self.sock_in_root}
  log /tmp/vpp-gre-rx-test.log
  full-coredump
}}
api-trace {{ on }}
buffers {{
  buffers-per-numa 4096
}}
plugins {{
  plugin default {{ disable }}
  plugin gre_plugin.so {{ enable }}
  plugin crypto_openssl_plugin.so {{ enable }}
  plugin ping_plugin.so {{ enable }}
}}
"""
        with open(self.root + self.conf_in_root, "w") as f:
            f.write(conf)

        # Spawn VPP inside isolated mount+net namespace + chroot
        script = f"""
set -e
mount --make-rprivate /
mkdir -p "{self.root}/proc" "{self.root}/sys" "{self.root}/dev/shm" "{self.root}/run"
mount -t proc proc "{self.root}/proc"
mount -t sysfs sysfs "{self.root}/sys"
mount -t tmpfs tmpfs "{self.root}/dev/shm"
ip link set lo up
exec chroot "{self.root}" /usr/bin/vpp -c "{self.conf_in_root}"
"""
        self.proc = subprocess.Popen(
            ["unshare", "-mn", "--fork", "bash", "-c", script],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        for _ in range(100):
            if os.path.exists(sock_host):
                time.sleep(0.15)
                return
            if self.proc.poll() is not None:
                out = self.proc.stdout.read() if self.proc.stdout else ""
                raise RuntimeError(f"VPP exited early ({self.proc.returncode}): {out}")
            time.sleep(0.1)
        raise RuntimeError("Timed out waiting for VPP CLI socket")

    def cli(self, cmd: str, allow_err: bool = False) -> str:
        res = subprocess.run(
            ["chroot", self.root, "/usr/bin/vppctl", "-s", self.sock_in_root, cmd],
            capture_output=True,
            text=True,
            timeout=15,
        )
        out = (res.stdout or "") + (res.stderr or "")
        if not allow_err and (res.returncode != 0 or re.search(r"unknown input|parse error|failed:", out, re.I)):
            # Do not print raw SA add commands that carry key strings
            safe_cmd = "<ipsec sa command redacted>" if "crypto-key" in cmd or "integ-key" in cmd else cmd
            raise RuntimeError(f"CLI failed ({res.returncode}) for `{safe_cmd}`:\n{out}")
        return out

    def stop(self) -> None:
        if self.proc is not None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=5)
            self.proc = None


def inject_pcap(vpp: VppSandbox, name: str, pcap_in_root: str) -> str:
    vpp.cli("clear trace")
    vpp.cli("trace add pg-input 20")
    vpp.cli(f"packet-generator new pcap {pcap_in_root} source pg0 name {name} limit 1")
    vpp.cli(f"packet-generator enable {name}")
    time.sleep(0.1)
    vpp.cli(f"packet-generator delete {name}")
    return vpp.cli("show trace")


def get_rx_packets(show_int_out: str, ifname: str) -> int:
    lines = show_int_out.splitlines()
    for i, line in enumerate(lines):
        if line.startswith(ifname + " ") or line.strip().startswith(ifname + " "):
            # Look at this line and following indented counter lines
            for sub in lines[i : i + 6]:
                m = re.search(r"\brx packets\s+(\d+)", sub)
                if m:
                    return int(m.group(1))
            return 0
    return 0


def run_suite(root: str, expect_baseline_fail: bool = False) -> int:
    # Deterministic synthetic test-only keys (never printed)
    k_enc_1 = bytes.fromhex("11" * 16)
    k_auth_1 = bytes.fromhex("22" * 32)
    k_enc_2 = bytes.fromhex("33" * 16)
    k_auth_2 = bytes.fromhex("44" * 32)
    iv_base = bytes.fromhex("a0a1a2a3a4a5a6a7a8a9aaabacadaeaf")

    peer_underlay_mac = "02:00:27:fe:00:07"
    local_underlay_mac = "02:00:27:fe:00:06"
    peer_overlay_mac = "02:00:10:00:00:07"
    local_overlay_mac = "02:00:10:00:00:06"
    local_tra_mac = "02:00:20:00:00:06"
    local_other_mac = "02:00:30:00:00:06"

    vpp = VppSandbox(root)
    try:
        vpp.start()
        ver = vpp.cli("show version verbose")
        bufs = vpp.cli("show buffers")
        print("=== VPP Version & Buffers ===")
        for line in (ver + "\n" + bufs).splitlines():
            if any(k in line for k in ("Version:", "headroom", "Pool Name", "default-numa-0")):
                print(" ", line)
        assert "256 bytes" in ver and "256 bytes" in bufs, "Expected headroom 256 bytes"

        # Create underlay pg0 + BD 2 + loop2 (BVI, 10.101.0.6/31 and 10.102.0.6/31)
        vpp.cli("create packet-generator interface pg0")
        vpp.cli("set interface state pg0 up")

        vpp.cli(f"create loopback interface mac {local_underlay_mac} instance 2")
        vpp.cli("set interface state loop2 up")
        vpp.cli("set interface ip address loop2 10.101.0.6/31")
        vpp.cli("set interface ip address loop2 10.102.0.6/31")
        vpp.cli("set interface ip address loop2 10.101.0.8/31")
        vpp.cli("set interface l2 bridge loop2 2 bvi")
        vpp.cli("set interface l2 bridge pg0 2")
        vpp.cli(f"set ip neighbor static loop2 10.101.0.7 {peer_underlay_mac}")
        vpp.cli(f"set ip neighbor static loop2 10.102.0.7 {peer_underlay_mac}")
        vpp.cli(f"set ip neighbor static loop2 10.101.0.9 {peer_underlay_mac}")

        # --- Tunnel 0 (gre0): L2 GRE TEB protected by TUNNEL-MODE IPsec SA (mirrors X-1/X-2!) ---
        # NOTE: NO IPv4 address or IPv4 enable on gre0!
        vpp.cli(f"create loopback interface mac {local_overlay_mac} instance 1")
        vpp.cli("set interface state loop1 up")
        vpp.cli("set interface ip address loop1 10.100.0.6/31")
        vpp.cli("set interface l2 bridge loop1 1 bvi")
        vpp.cli(f"set ip neighbor static loop1 10.100.0.7 {peer_overlay_mac}")

        vpp.cli("create gre tunnel src 10.101.0.6 dst 10.101.0.7 teb instance 0")
        vpp.cli("set interface state gre0 up")
        vpp.cli("set interface l2 bridge gre0 1")

        # SAs for gre0: tunnel mode (matching X-1/X-2 aes-cbc-128 + sha-256-128)
        vpp.cli(
            f"ipsec sa add 3 spi 6 esp crypto-alg aes-cbc-128 crypto-key {k_enc_1.hex()} "
            f"integ-alg sha-256-128 integ-key {k_auth_1.hex()} "
            f"tunnel src 10.101.0.7 dst 10.101.0.6 inbound"
        )
        vpp.cli(
            f"ipsec sa add 4 spi 7 esp crypto-alg aes-cbc-128 crypto-key {k_enc_1.hex()} "
            f"integ-alg sha-256-128 integ-key {k_auth_1.hex()} "
            f"tunnel src 10.101.0.6 dst 10.101.0.7"
        )
        vpp.cli("ipsec tunnel protect gre0 sa-in 3 sa-out 4")

        # --- Tunnel 1 (gre1): L2 GRE TEB protected by TRANSPORT-MODE IPsec SA (6.4.32 compat) ---
        vpp.cli(f"create loopback interface mac {local_tra_mac} instance 3")
        vpp.cli("set interface state loop3 up")
        vpp.cli("set interface ip address loop3 10.100.1.6/31")
        vpp.cli("set interface l2 bridge loop3 3 bvi")
        vpp.cli(f"set ip neighbor static loop3 10.100.1.7 {peer_overlay_mac}")

        vpp.cli("create gre tunnel src 10.102.0.6 dst 10.102.0.7 teb instance 1")
        vpp.cli("set interface state gre1 up")
        vpp.cli("set interface l2 bridge gre1 3")

        vpp.cli(
            f"ipsec sa add 13 spi 16 esp crypto-alg aes-cbc-128 crypto-key {k_enc_2.hex()} "
            f"integ-alg sha-256-128 integ-key {k_auth_2.hex()} inbound"
        )
        vpp.cli(
            f"ipsec sa add 14 spi 17 esp crypto-alg aes-cbc-128 crypto-key {k_enc_2.hex()} "
            f"integ-alg sha-256-128 integ-key {k_auth_2.hex()}"
        )
        vpp.cli("ipsec tunnel protect gre1 sa-in 13 sa-out 14")

        # --- Tunnel 2 (gre2): Second GRE TEB tunnel (for cross-tunnel spoofing negative test) ---
        vpp.cli(f"create loopback interface mac {local_other_mac} instance 4")
        vpp.cli("set interface state loop4 up")
        vpp.cli("set interface ip address loop4 10.100.2.6/31")
        vpp.cli("set interface l2 bridge loop4 4 bvi")

        vpp.cli("create gre tunnel src 10.101.0.8 dst 10.101.0.9 teb instance 2")
        vpp.cli("set interface state gre2 up")
        vpp.cli("set interface l2 bridge gre2 4")

        # Confirm gre0 truly does NOT have IPv4 enabled
        gre0_feats = vpp.cli("show interface features gre0")
        assert "ip4-not-enabled" in gre0_feats, f"gre0 should remain L2 without IPv4 enabled:\n{gre0_feats}"

        pcap_host_dir = root + vpp.pcap_dir_in_root

        # =====================================================================
        # CASE 1: Positive - Tunnel-mode ESP protecting L2 GRE TEB (no IPv4 on gre0)
        # =====================================================================
        inner_icmp = build_icmp_echo(0x1111, 1)
        inner_ip = build_ip4("10.100.0.7", "10.100.0.6", 1, inner_icmp)
        inner_eth = build_eth(local_overlay_mac, peer_overlay_mac, 0x0800, inner_ip)
        gre_pkt = build_ip4("10.101.0.7", "10.101.0.6", 47, build_gre_teb(inner_eth), ttl=254)
        esp_pkt = build_esp_aes_cbc_sha256_128(6, 1, 4, gre_pkt, k_enc_1, k_auth_1, iv_base)
        outer_frame = build_eth(
            local_underlay_mac,
            peer_underlay_mac,
            0x0800,
            build_ip4("10.101.0.7", "10.101.0.6", 50, esp_pkt),
        )
        write_pcap(f"{pcap_host_dir}/case1.pcap", [outer_frame])

        rx_before = get_rx_packets(vpp.cli("show interface gre0"), "gre0")
        trace1 = inject_pcap(vpp, "case1", f"{vpp.pcap_dir_in_root}/case1.pcap")
        rx_after = get_rx_packets(vpp.cli("show interface gre0"), "gre0")
        print("\n=== CASE 1 (Tunnel-mode GRE TEB RX, no IPv4 on gre0) ===")
        for line in trace1.splitlines():
            if re.match(r"^\d\d:\d\d:\d\d:\d+:|\s+rx:|ip4-local:|GRE |ICMP ", line):
                print(" ", line)

        if expect_baseline_fail:
            assert "ip4-not-enabled" in trace1 and "rx:gre0" in trace1, (
                f"Expected baseline reproduction of ip4-not-enabled on rx:gre0!\n{trace1}"
            )
            assert "gre4-input" not in trace1, "Baseline unexpectedly reached gre4-input"
            print("BASELINE-REPRO-1 OK: reproduced esp4-decrypt-tun -> ip4-input-no-checksum -> ip4-not-enabled (rx:gre0)")
        else:
            assert "ip4-not-enabled" not in trace1, f"Unexpected ip4-not-enabled drop!\n{trace1}"
            for expected_node in (
                "ipsec4-tun-input",
                "esp4-decrypt-tun",
                "ip4-input-no-checksum",
                "ip4-lookup",
                "ip4-receive",
                "gre4-input",
                "ethernet-input",
                "l2-input",
                "l2-fwd",
                "ip4-icmp-echo-request",
                "gre-teb-encap",
                "esp4-encrypt-tun",
            ):
                assert expected_node in trace1, f"Missing expected node `{expected_node}` in Case 1 trace!\n{trace1}"
            assert "bvi" in trace1 and "10.100.0.6" in trace1, f"Expected loop1 BVI delivery in Case 1 trace!\n{trace1}"
            assert rx_after - rx_before == 1, f"Expected gre0 rx packets +1 (got +{rx_after - rx_before})"
            print(f"PASS CASE 1: GRE TEB decrypted -> gre4-input -> loop1 -> ICMP reply encrypted; gre0 rx +{rx_after - rx_before}")

        # =====================================================================
        # CASE 2: Positive - Transport-mode ESP protecting L2 GRE TEB (6.4.32 compat)
        # =====================================================================
        inner_icmp2 = build_icmp_echo(0x2222, 1)
        inner_ip2 = build_ip4("10.100.1.7", "10.100.1.6", 1, inner_icmp2)
        inner_eth2 = build_eth(local_tra_mac, peer_overlay_mac, 0x0800, inner_ip2)
        esp_tra = build_esp_aes_cbc_sha256_128(16, 1, 47, build_gre_teb(inner_eth2), k_enc_2, k_auth_2, iv_base)
        outer_tra = build_eth(
            local_underlay_mac,
            peer_underlay_mac,
            0x0800,
            build_ip4("10.102.0.7", "10.102.0.6", 50, esp_tra),
        )
        write_pcap(f"{pcap_host_dir}/case2.pcap", [outer_tra])
        trace2 = inject_pcap(vpp, "case2", f"{vpp.pcap_dir_in_root}/case2.pcap")
        print("\n=== CASE 2 (Transport-mode GRE TEB RX, 6.4.32 compat) ===")
        for line in trace2.splitlines():
            if re.match(r"^\d\d:\d\d:\d\d:\d+:|\s+rx:", line):
                print(" ", line)
        assert "ip4-not-enabled" not in trace2, f"Case 2 unexpected ip4-not-enabled!\n{trace2}"
        for expected_node in ("ipsec4-tun-input", "esp4-decrypt-tun", "l2-input", "l2-fwd", "ip4-icmp-echo-request", "gre-teb-encap", "esp4-encrypt-tun"):
            assert expected_node in trace2, f"Missing `{expected_node}` in Case 2 trace!\n{trace2}"
        print("PASS CASE 2: Transport-mode GRE TEB -> esp4-decrypt-tun -> l2-input -> loop3 -> ICMP reply works")

        # =====================================================================
        # CASE 3: Negative - Cross-tunnel spoofing (valid gre0 SA, spoofed inner IP for gre2)
        # =====================================================================
        spoof_icmp = build_icmp_echo(0x3333, 1)
        spoof_ip = build_ip4("10.100.2.7", "10.100.2.6", 1, spoof_icmp)
        spoof_eth = build_eth(local_other_mac, peer_overlay_mac, 0x0800, spoof_ip)
        # Inner tunnel IP targets gre2 (10.101.0.9 -> 10.101.0.8) instead of gre0 (10.101.0.7 -> 10.101.0.6)!
        spoof_gre = build_ip4("10.101.0.9", "10.101.0.8", 47, build_gre_teb(spoof_eth), ttl=254)
        spoof_esp = build_esp_aes_cbc_sha256_128(6, 2, 4, spoof_gre, k_enc_1, k_auth_1, iv_base)
        spoof_frame = build_eth(
            local_underlay_mac,
            peer_underlay_mac,
            0x0800,
            build_ip4("10.101.0.7", "10.101.0.6", 50, spoof_esp),
        )
        write_pcap(f"{pcap_host_dir}/case3.pcap", [spoof_frame])
        trace3 = inject_pcap(vpp, "case3", f"{vpp.pcap_dir_in_root}/case3.pcap")
        print("\n=== CASE 3 (Negative: Cross-tunnel inner IP spoofing on gre0 SA) ===")
        for line in trace3.splitlines():
            if re.match(r"^\d\d:\d\d:\d\d:\d+:|\s+rx:|esp4-decrypt-tun:", line):
                print(" ", line)
        if expect_baseline_fail:
            print("BASELINE-OBSERVED-3: in unfixed VPP, if (irt->is_tunnel) bypassed inner IP check -> ip4-input-no-checksum")
        else:
            assert "ip4-drop" in trace3 and "no tunnel protocol" in trace3, (
                f"Expected esp4-decrypt-tun drop (no tunnel protocol) in Case 3!\n{trace3}"
            )
            assert "gre4-input" not in trace3 and "loop4-output" not in trace3, (
                f"Spoofed cross-tunnel packet leaked past esp4-decrypt-tun!\n{trace3}"
            )
            print("PASS CASE 3: Cross-tunnel spoofed inner IP dropped at esp4-decrypt-tun (no tunnel protocol)")

        # =====================================================================
        # CASE 4: Negative - Unknown SPI / wrong SA
        # =====================================================================
        bad_spi_esp = build_esp_aes_cbc_sha256_128(999, 1, 4, gre_pkt, k_enc_1, k_auth_1, iv_base)
        bad_spi_frame = build_eth(
            local_underlay_mac,
            peer_underlay_mac,
            0x0800,
            build_ip4("10.101.0.7", "10.101.0.6", 50, bad_spi_esp),
        )
        write_pcap(f"{pcap_host_dir}/case4.pcap", [bad_spi_frame])
        trace4 = inject_pcap(vpp, "case4", f"{vpp.pcap_dir_in_root}/case4.pcap")
        print("\n=== CASE 4 (Negative: Unknown SPI / wrong SA) ===")
        for line in trace4.splitlines():
            if re.match(r"^\d\d:\d\d:\d\d:\d+:|ipsec4-tun-input:", line):
                print(" ", line)
        assert "esp4-decrypt-tun" not in trace4 and "gre4-input" not in trace4, (
            f"Unknown SPI packet should not reach decrypt/gre!\n{trace4}"
        )
        assert "ipsec4-no-such-tunnel" in trace4, f"Expected ipsec4-no-such-tunnel in Case 4!\n{trace4}"
        print("PASS CASE 4: Unknown SPI rejected at ipsec4-tun-input (ipsec4-no-such-tunnel)")

        # =====================================================================
        # CASE 5: Negative - Protected interface gre0 admin-down, then recovery
        # =====================================================================
        vpp.cli("set interface state gre0 down")
        esp_pkt_down = build_esp_aes_cbc_sha256_128(6, 3, 4, gre_pkt, k_enc_1, k_auth_1, iv_base)
        down_frame = build_eth(
            local_underlay_mac,
            peer_underlay_mac,
            0x0800,
            build_ip4("10.101.0.7", "10.101.0.6", 50, esp_pkt_down),
        )
        write_pcap(f"{pcap_host_dir}/case5_down.pcap", [down_frame])
        trace5_down = inject_pcap(vpp, "case5_down", f"{vpp.pcap_dir_in_root}/case5_down.pcap")
        print("\n=== CASE 5 (Negative: gre0 admin-down) ===")
        for line in trace5_down.splitlines():
            if re.match(r"^\d\d:\d\d:\d\d:\d+:|\s+rx:|ipsec4-tun-input:", line):
                print(" ", line)
        assert "esp4-decrypt-tun" not in trace5_down and "gre4-input" not in trace5_down, (
            f"Admin-down gre0 packet should not reach decrypt/gre!\n{trace5_down}"
        )
        assert "disabled" in trace5_down, f"Expected disabled drop in Case 5!\n{trace5_down}"
        vpp.cli("set interface state gre0 up")

        if not expect_baseline_fail:
            esp_pkt_up = build_esp_aes_cbc_sha256_128(6, 4, 4, gre_pkt, k_enc_1, k_auth_1, iv_base)
            up_frame = build_eth(
                local_underlay_mac,
                peer_underlay_mac,
                0x0800,
                build_ip4("10.101.0.7", "10.101.0.6", 50, esp_pkt_up),
            )
            write_pcap(f"{pcap_host_dir}/case5_up.pcap", [up_frame])
            trace5_up = inject_pcap(vpp, "case5_up", f"{vpp.pcap_dir_in_root}/case5_up.pcap")
            assert "gre4-input" in trace5_up and "ip4-icmp-echo-request" in trace5_up, (
                f"Expected recovery after gre0 up!\n{trace5_up}"
            )
            print("PASS CASE 5: Admin-down gre0 dropped at ipsec4-tun-input (disabled), recovered on up")

        # =====================================================================
        # CASE 6: Negative - Malformed raw GRE (next_header=47) inside tunnel-mode is_protect SA
        # =====================================================================
        raw_gre_esp = build_esp_aes_cbc_sha256_128(6, 5, 47, build_gre_teb(inner_eth), k_enc_1, k_auth_1, iv_base)
        raw_gre_frame = build_eth(
            local_underlay_mac,
            peer_underlay_mac,
            0x0800,
            build_ip4("10.101.0.7", "10.101.0.6", 50, raw_gre_esp),
        )
        write_pcap(f"{pcap_host_dir}/case6.pcap", [raw_gre_frame])
        trace6 = inject_pcap(vpp, "case6", f"{vpp.pcap_dir_in_root}/case6.pcap")
        print("\n=== CASE 6 (Negative: Malformed next_header=GRE inside tunnel-mode is_protect SA) ===")
        for line in trace6.splitlines():
            if re.match(r"^\d\d:\d\d:\d\d:\d+:|\s+rx:|esp4-decrypt-tun:", line):
                print(" ", line)
        if not expect_baseline_fail:
            assert "ip4-drop" in trace6 and "no tunnel protocol" in trace6, (
                f"Expected no tunnel protocol drop for malformed raw GRE in tunnel SA!\n{trace6}"
            )
            assert "l2-input" not in trace6.split("esp4-decrypt-tun")[1], (
                f"Malformed raw GRE leaked to l2-input!\n{trace6}"
            )
            print("PASS CASE 6: Malformed next_header=GRE in tunnel-mode protect SA dropped cleanly")

        # Final sanity: gre0 still L2 without IPv4 enabled
        gre0_feats_after = vpp.cli("show interface features gre0")
        assert "ip4-not-enabled" in gre0_feats_after, "gre0 must still have IPv4 disabled"

        if expect_baseline_fail:
            print("\nALL BASELINE REPRODUCTION ASSERTIONS MATCHED.")
        else:
            print("\nALL 6 REGRESSION TEST CASES PASSED.")
        return 0
    finally:
        vpp.stop()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", required=True, help="Path to extracted VPP Debian rootfs")
    ap.add_argument("--expect-baseline-fail", action="store_true", help="Assert baseline bug reproduction")
    args = ap.parse_args()
    return run_suite(args.root, expect_baseline_fail=args.expect_baseline_fail)


if __name__ == "__main__":
    sys.exit(main())
