"""Loopback interoperability test. Pass paths to Wind, the official Hysteria 2 CLI, and openssl."""
import argparse
import asyncio
import contextlib
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import tempfile


HOST = "127.0.0.1"


def free_port(kind):
    with socket.socket(socket.AF_INET, kind) as sock:
        sock.bind((HOST, 0))
        return sock.getsockname()[1]


class EchoUDP(asyncio.DatagramProtocol):
    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, addr):
        self.transport.sendto(data, addr)


class LossyLink(asyncio.DatagramProtocol):
    """Delay each direction and drop every fifth full-sized uplink datagram during a transfer."""
    def __init__(self, server):
        self.server = server
        self.client = None
        self.measuring = False
        self.packets = self.dropped = 0

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, addr):
        if addr == self.server:
            target = self.client
        else:
            self.client, target = addr, self.server
            if self.measuring and len(data) >= 1000:
                self.packets += 1
                if self.packets % 5 == 0:
                    self.dropped += 1
                    return
        asyncio.get_running_loop().call_later(0.012, self.transport.sendto, data, target)


async def echo_tcp(reader, writer):
    try:
        while data := await reader.read(65536):
            writer.write(data)
            await writer.drain()
    except ConnectionResetError:
        # The fixture terminates the proxy at the end of each case.
        pass
    finally:
        writer.close()
        with contextlib.suppress(ConnectionResetError):
            await writer.wait_closed()


@contextlib.asynccontextmanager
async def process(args, directory, name):
    log = directory / (name + ".log")
    with log.open("wb") as output:
        child = await asyncio.create_subprocess_exec(*args, cwd=directory, stdout=output, stderr=output)
        try:
            yield child
        finally:
            if child.returncode is None:
                child.terminate()
            await child.wait()


async def open_tunnel(port, child):
    async with asyncio.timeout(8):
        while child.returncode is None:
            try:
                return await asyncio.open_connection(HOST, port)
            except ConnectionRefusedError:
                await asyncio.sleep(0.05)
    raise RuntimeError("Wind exited before accepting a connection")


async def udp_exchange(port, payload):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.setblocking(False)
        sock.connect((HOST, port))
        loop = asyncio.get_running_loop()
        await loop.sock_sendall(sock, payload)
        reply = await asyncio.wait_for(loop.sock_recv(sock, 65536), 8)
        assert reply == payload, "UDP payload or session mismatch"


async def probe(args, directory):
    key = directory / "key.pem"
    cert = directory / "cert.pem"
    subprocess.run([args.openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                    "-subj", "/CN=localhost", "-keyout", str(key), "-out", str(cert)],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    password = secrets.token_urlsafe()
    proxy = free_port(socket.SOCK_DGRAM)
    server_config = {"listen": f"{HOST}:{proxy}", "tls": {"cert": str(cert), "key": str(key)},
                     "auth": {"type": "password", "password": password}}
    server_config["bandwidth"] = {"down": "2 mbps"}
    loop = asyncio.get_running_loop()
    udp, _ = await loop.create_datagram_endpoint(EchoUDP, local_addr=(HOST, 0))
    relay, link = await loop.create_datagram_endpoint(lambda: LossyLink((HOST, proxy)), local_addr=(HOST, 0))
    try:
        async with await asyncio.start_server(echo_tcp, HOST, 0) as echo:
            tcp_port = free_port(socket.SOCK_STREAM)
            udp_port = free_port(socket.SOCK_DGRAM)
            def tunnel(network, listen, remote):
                return {"type": "tunnel", "tag": network, "network": network,
                        "listen_addr": f"{HOST}:{listen}", "remote_addr": f"{HOST}:{remote}"}
            outbound = {"type": "hysteria2", "tag": "proxy", "server_addr": f"{HOST}:{proxy}",
                        "sni": "localhost", "password": password, "skip_cert_verify": True}
            wind_config = {"inbounds": [tunnel("tcp", tcp_port, echo.sockets[0].getsockname()[1]),
                                        tunnel("udp", udp_port, udp.get_extra_info("sockname")[1])],
                           "outbounds": [outbound]}
            for case, limits in [
                ("success", {}),
                ("brutal-upload", {"upload_bytes_per_second": 4_000_000}),
                ("brutal-download", {"download_bytes_per_second": 200_000}),
                ("loss-compensated", {"upload_bytes_per_second": 200_000}),
                ("loss-uncompensated", {"upload_bytes_per_second": 200_000, "disable_loss_compensation": True}),
                ("server-auto", {"upload_bytes_per_second": 1000, "download_bytes_per_second": 1000}),
                ("wrong-password", {}), ("untrusted-certificate", {}),
            ]:
                server_config["ignoreClientBandwidth"] = case == "server-auto"
                (directory / "server.yaml").write_text(json.dumps(server_config))
                wind_config["outbounds"] = [{**outbound, **limits}]
                current = wind_config["outbounds"][0]
                if case.startswith("loss-"):
                    current["server_addr"] = f"{HOST}:{relay.get_extra_info('sockname')[1]}"
                async with process([args.server, "server", "-c", "server.yaml"], directory, "server") as server:
                    current["password"] = secrets.token_urlsafe() if case == "wrong-password" else password
                    if case == "untrusted-certificate":
                        del current["skip_cert_verify"]
                    else:
                        current["skip_cert_verify"] = True
                    (directory / "wind.yaml").write_text(json.dumps(wind_config))
                    async with process([args.wind, "-c", "wind.yaml"], directory, case) as wind:
                        reader, writer = await open_tunnel(tcp_port, wind)
                        try:
                            data = os.urandom(8192)
                            writer.write(data)
                            await writer.drain()
                            if case not in ("wrong-password", "untrusted-certificate"):
                                assert await asyncio.wait_for(reader.readexactly(len(data)), 15) == data
                                if case.startswith(("brutal-", "loss-")) or case == "server-auto":
                                    bulk = os.urandom(512_000)
                                    link.packets = link.dropped = 0
                                    link.measuring = case.startswith("loss-")
                                    start = loop.time()
                                    writer.write(bulk)
                                    await writer.drain()
                                    assert await asyncio.wait_for(reader.readexactly(len(bulk)), 15) == bulk
                                    elapsed = loop.time() - start
                                    if link.measuring:
                                        link.measuring = False
                                        assert link.dropped == link.packets // 5 and link.dropped > 0
                                        print(f"{case}: dropped {link.dropped}/{link.packets} uplink datagrams")
                                    if case.startswith("brutal-"):
                                        rate = 250_000 if case == "brutal-upload" else 200_000
                                        measured = len(bulk) / elapsed
                                        assert rate * 0.5 <= measured <= rate * 1.25, (case, measured, rate)
                                    print(f"{case}: {len(bulk) / elapsed:,.0f} payload bytes/s", flush=True)
                                await asyncio.gather(udp_exchange(udp_port, b"small"),
                                                     udp_exchange(udp_port, os.urandom(3000)))
                                writer.write(b"again")
                                assert await asyncio.wait_for(reader.readexactly(5), 5) == b"again"
                            else:
                                try:
                                    assert await asyncio.wait_for(reader.read(1), 15) == b""
                                except ConnectionResetError:
                                    pass
                        finally:
                            writer.close()
                            with contextlib.suppress(ConnectionResetError):
                                await writer.wait_closed()
                        assert wind.returncode is None, "Wind exited during relay"
                    assert server.returncode is None, "official server exited unexpectedly"
                    print(case, "passed", flush=True)
    finally:
        relay.close()
        udp.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for flag in ("wind", "server", "openssl"):
        parser.add_argument("--" + flag, required=True, type=lambda x: str(Path(x).resolve()))
    with tempfile.TemporaryDirectory(prefix="wind-hysteria2-") as tmp:
        asyncio.run(probe(parser.parse_args(), Path(tmp)))
