"""Exercise the VPN without opening a listener or changing the host network."""

import subprocess
import sys
import threading
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from client.client import Client
from common import dns, packet, tun
from server.server import Connection, Server


ACK = packet.AcknowledgementPacket().get_buffer()
NACK = packet.NegativeAcknowledgementPacket().get_buffer()


def configuration(mtu=b"\x00\x00\x05\xdc"):
    settings = packet.ConfigurationPacket()
    settings.set_ipv4_address(b"10.0.0.2")
    settings.set_netmask(b"255.255.255.0")
    settings.set_default_gw(b"10.0.0.1")
    settings.set_mtu(mtu)
    return settings.get_buffer()


def stream(*chunks):
    sock = Mock(spec=["recv", "sendall", "settimeout", "shutdown", "close"])
    sock.recv.side_effect = chunks
    return sock


class PacketTests(unittest.TestCase):
    def test_split_and_combined_packets(self):
        wire = ACK + configuration()
        sock = stream(wire[:1], wire[1:3], wire[3:], b"")
        reader = packet.PacketReader(sock, 1500)
        self.assertEqual(reader.read(), ACK)
        self.assertEqual(reader.read(), configuration())
        self.assertEqual(sock.recv.call_count, 3)
        with self.assertRaises(EOFError):
            reader.read()

    def test_preserve_received_types(self):
        for cls in (packet.AuthenticationPacket, packet.ConfigurationPacket,
                    packet.DataPacket, packet.AcknowledgementPacket,
                    packet.PingPacket, packet.PongPacket):
            with self.subTest(cls=cls):
                self.assertEqual(cls(bytes(NACK)).get_type(), packet.PACKET_TYPE_NACK)
        self.assertEqual(packet.NegativeAcknowledgementPacket(ACK).get_type(),
                         packet.PACKET_TYPE_ACK)

    def test_truncated_packet_and_attributes(self):
        with self.assertRaises(EOFError):
            packet.PacketReader(stream(configuration()[:-1], b""), 1500).read()
        for wire in (b"\0", configuration()[:-1], b"\0\3\0\1\7",
                     b"\0\3\0\4\7\0\0\1"):
            with self.subTest(wire=wire), self.assertRaises(ValueError):
                packet.DataPacket(wire).get_payload()


class ClientTests(unittest.TestCase):
    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.resolver = Path(temporary.name) / "resolv.conf"
        self.original = b"search example.test\nnameserver 192.0.2.2\n"
        self.resolver.write_bytes(self.original)
        self.commands = []
        self.preexisting = False
        self.fail = None
        for target in (patch.object(dns, "Path", return_value=self.resolver),
                       patch("subprocess.run", side_effect=self.run_command),
                       patch.object(tun, "Tun")):
            self.addCleanup(target.stop)
            target.start()

    def run_command(self, args, **kwargs):
        self.assertIsInstance(args, list)
        self.assertFalse(kwargs.get("shell"))
        self.commands.append(args)
        if "-C" in args:
            return subprocess.CompletedProcess(args, 0 if self.preexisting else 1)
        self.assertTrue(kwargs["check"])
        if self.fail in args:
            raise subprocess.CalledProcessError(1, args)
        if "-n" in args:
            stdout = b"1\n" if self.preexisting else b"0\n"
        else:
            stdout = b"existing host route\n" if self.preexisting else b""
        return subprocess.CompletedProcess(args, 0, stdout)

    def client(self, *chunks):
        config = dict(SERVER_IP="198.51.100.1", SERVER_PORT=443, SERVER_HOSTNAME="vpn.test",
                      DEFAULT_GW="192.0.2.1", DNS_SERVER="192.0.2.53", TUN_NAME="tun1",
                      BUFFER_SIZE=1500, DATA_TIMEOUT=600, USERNAME="user", PASSWORD="test")
        with patch("socket.create_connection"), patch("ssl.create_default_context") as context:
            context.return_value.wrap_socket.return_value = stream(*chunks)
            client = Client(config)
        self.addCleanup(client.exit_handler)
        return client

    def test_rejection_or_invalid_configuration_leaves_host_alone(self):
        for reply in (NACK, ACK + ACK, ACK + configuration(b"\xdc\x05\0\0"),
                      ACK + configuration(b"\x05\xdc")):
            with self.subTest(reply=reply):
                client = self.client(reply)
                with self.assertRaises(ValueError):
                    client.loop()
                client.exit_handler()
                client.secure_socket.close.assert_called_once()
                client.secure_socket.sendall.assert_called_once()
                tun.Tun.assert_not_called()
                self.assertEqual(self.commands, [])
                self.assertEqual(self.resolver.read_bytes(), self.original)

    def test_second_route_failure_only_removes_successful_routes(self):
        self.fail = "128.0.0.0/1"
        client = self.client(ACK + configuration())
        with self.assertRaises(subprocess.CalledProcessError):
            client.loop()
        self.assertEqual([cmd[4] for cmd in self.commands if "del" in cmd],
                         ["0.0.0.0/1", "198.51.100.1/32"])
        self.assertEqual(self.resolver.read_bytes(), self.original)
        self.assertTrue(all(cmd[0] == "ip" for cmd in self.commands))
        tun.Tun.return_value.close.assert_called_once()
        client.secure_socket.close.assert_called_once()

    def test_failed_masquerade_rolls_back_only_completed_steps(self):
        self.fail = "-A"
        client = self.client(ACK + configuration())
        with self.assertRaises(subprocess.CalledProcessError):
            client.loop()
        client.exit_handler()
        self.assertEqual(self.resolver.read_bytes(), self.original)
        tun.Tun.return_value.close.assert_called_once()
        self.assertEqual(self.commands[-4:], [
            ["sysctl", "-w", "net.ipv4.ip_forward=0"],
            ["ip", "-4", "route", "del", "128.0.0.0/1", "dev", "tun1"],
            ["ip", "-4", "route", "del", "0.0.0.0/1", "dev", "tun1"],
            ["ip", "-4", "route", "del", "198.51.100.1/32", "via", "192.0.2.1"],
        ])
        self.assertFalse(any("-D" in cmd or "default" in cmd for cmd in self.commands))

    def test_early_worker_failure_stays_stopped(self):
        client = self.client(ACK + configuration(), b"")

        def start():
            self.assertTrue(client.sm.is_running())
            client.tun_loop()

        with patch("threading.Thread.start", side_effect=start) as worker, self.assertLogs():
            client.loop()
        worker.assert_called_once()
        self.assertTrue(client.sm.is_stalled())
        tun.Tun.assert_called_once_with("tun1", "10.0.0.2", "255.255.255.0", 1500)
        tun.Tun.return_value.close.assert_called_once()
        self.assertEqual(sum("-D" in cmd for cmd in self.commands), 1)
        self.assertEqual(self.resolver.read_bytes(), self.original)

    def test_preexisting_settings_and_later_dns_changes_survive(self):
        self.preexisting = True
        client = self.client(configuration())
        client._configure()
        self.assertEqual(self.resolver.read_bytes(), b"nameserver 192.0.2.53\n")
        self.resolver.write_bytes(b"nameserver 192.0.2.99\n")
        client.exit_handler()
        self.assertEqual(self.resolver.read_bytes(), b"nameserver 192.0.2.99\n")
        for cmd in self.commands:
            self.assertFalse(set(cmd) & {"-A", "-D", "-w", "default"})
            if "add" in cmd or "del" in cmd:
                self.assertIn(cmd[4], ("0.0.0.0/1", "128.0.0.0/1"))

    def test_cleanup_continues_after_a_failed_command(self):
        client = self.client(configuration())
        client._configure()
        self.fail = "-D"
        with self.assertRaises(subprocess.CalledProcessError):
            client.exit_handler()
        client.exit_handler()
        self.assertEqual(sum("-D" in cmd for cmd in self.commands), 1)
        self.assertEqual(self.resolver.read_bytes(), self.original)
        self.assertEqual(sum("del" in cmd for cmd in self.commands), 3)
        tun.Tun.return_value.close.assert_called_once()
        client.secure_socket.close.assert_called_once()

    def test_data_writes_and_type_check(self):
        client = self.client(ACK)
        client.write_to_secure_socket(b"frame")
        sent, = client.secure_socket.sendall.call_args.args
        self.assertEqual(packet.DataPacket(sent).get_payload(), b"frame")
        with self.assertRaises(ValueError):
            client.read_from_secure_socket()


class ServerTests(unittest.TestCase):
    def setUp(self):
        server = self.server = Server.__new__(Server)
        server.config = dict(BUFFER_SIZE=1500, DATA_TIMEOUT=600, SALT="test",
                             TUN_ADDRESS="10.0.0.1", TUN_NETMASK="255.255.255.0", TUN_MTU=1500)
        server.session_lock = threading.Lock()
        server.sessions = {}
        server.tun = Mock()
        server.database = Mock()
        server.ip_pool = Mock()
        server.ip_pool.lease_ip.return_value = "10.0.0.2"
        server.handshakes = threading.BoundedSemaphore(1)
        server.ctx = Mock()

    def test_failed_server_start_restores_forwarding_and_closes_devices(self):
        config = dict(self.server.config, TUN_NAME="tun0", LISTEN_ADDRESS="0.0.0.0",
                      LISTEN_PORT=443, CERTIFICATE_CHAIN="cert", PRIVATE_KEY="key")
        with patch("socket.socket") as sock, patch("ssl.SSLContext"), patch("common.pool.IpPool"), \
                patch.object(tun, "Tun") as device, patch("subprocess.run") as run:
            run.side_effect = [
                subprocess.CompletedProcess([], 0, stdout=b"0\n"),
                subprocess.CompletedProcess([], 0),
                subprocess.CompletedProcess([], 1),
                subprocess.CalledProcessError(1, "iptables"),
                subprocess.CompletedProcess([], 0),
            ]
            with self.assertRaises(subprocess.CalledProcessError):
                Server(config, self.server.database)
            run.assert_called_with(["sysctl", "-w", "net.ipv4.ip_forward=0"], check=True)
            device.return_value.close.assert_called_once()
            sock.return_value.__exit__.assert_called_once()

    def test_accept_defers_handshake_and_limits_pending_clients(self):
        server = self.server
        first, excess = stream(), stream()
        server.sock = Mock()
        server.sock.accept.side_effect = [ConnectionAbortedError, (first, ()), (excess, ()), StopIteration]
        with patch("threading.Thread") as worker, self.assertRaises(StopIteration):
            server.loop()
        self.assertEqual(worker.call_count, 2)  # Dispatcher and one TLS worker.
        server.ctx.wrap_socket.assert_not_called()
        excess.close.assert_called_once()
        server.ctx.wrap_socket.side_effect = TimeoutError
        job = worker.call_args.kwargs
        with self.assertLogs():
            job["target"](*job["args"])
        first.settimeout.assert_called_once_with(10)
        first.close.assert_called_once()
        self.assertTrue(server.handshakes.acquire(blocking=False))

    def test_wrong_packet_type_cannot_authenticate(self):
        login = packet.AuthenticationPacket()
        login.set_username(b"user")
        login.set_password(b"test")
        login.set_type(packet.PACKET_TYPE_DATA)
        sock = stream(login.get_buffer())
        Connection(sock, self.server.database, self.server).loop()
        self.server.database.is_authentic.assert_not_called()
        sock.sendall.assert_called_once_with(NACK)
        self.server.ip_pool.lease_ip.assert_not_called()

    def test_server_mtu_and_worker_start_failure(self):
        login = packet.AuthenticationPacket()
        login.set_username(b"user")
        login.set_password(b"test")
        sock = stream(login.get_buffer())
        conn = Connection(sock, self.server.database, self.server)
        with patch("threading.Thread.start", side_effect=RuntimeError), self.assertLogs():
            conn.loop()
        self.assertEqual(sock.sendall.call_args_list[0].args, (ACK,))
        sent, = sock.sendall.call_args_list[1].args
        settings = packet.ConfigurationPacket(sent)
        self.assertEqual(settings.get_type(), packet.PACKET_TYPE_CONFIGURATION)
        self.assertEqual(settings.get_ipv4_address(), b"10.0.0.2")
        self.assertEqual(settings.get_mtu(), b"\x00\x00\x05\xdc")
        self.assertEqual(self.server.sessions, {})
        self.server.ip_pool.release_ip.assert_called_once_with("10.0.0.2")
        sock.close.assert_called_once()

    def test_server_data_writes_and_type_check(self):
        sock = stream(ACK)
        conn = Connection(sock, self.server.database, self.server)
        conn.write_to_secure_socket(b"frame")
        sent, = sock.sendall.call_args.args
        self.assertEqual(packet.DataPacket(sent).get_payload(), b"frame")
        with self.assertRaises(ValueError):
            conn.read_from_secure_socket()
