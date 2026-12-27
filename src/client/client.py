#!/usr/bin/python3

# Copyright (C) 2019 strangebit

# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.

# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.

# You should have received a copy of the GNU General Public License
# along with this program.  If not, see <http://www.gnu.org/licenses/>.

"""Run the SOHO gateway that forwards traffic between a Linux TUN device and TLS."""

__author__ = "Dmitriy Kuptsov"
__copyright__ = "Copyright 2020, strangebit"
__license__ = "GPL"
__version__ = "0.0.1a"
__maintainer__ = "Dmitriy Kuptsov"
__email__ = "dmitriy.kuptsov@gmail.com"
__status__ = "development"

import logging
import os
import socket
import ssl
import struct
import sys
import threading
from contextlib import ExitStack, suppress
from ipaddress import IPv4Address, IPv4Network
from logging.handlers import RotatingFileHandler
from time import time

sys.path.append(os.getcwd())
from common import dns, nat, packet, routing, state, tun


def get_default_gateway():
    """Return the first IPv4 default gateway in /proc/net/route, or None."""
    with open("/proc/net/route") as fh:
        for line in fh:
            fields = line.strip().split()
            if fields[1] != '00000000' or not int(fields[3], 16) & 2:
                # RTF_GATEWAY (0x2) marks routes through a gateway.
                continue

            return socket.inet_ntoa(struct.pack("<L", int(fields[2], 16)))


class AuthenticationError(ValueError):
	"""The VPN login exchange failed before tunnel setup."""


class Client():
	"""Manage the TLS connection and the local end of the VPN tunnel."""

	def __init__(self, config):
		"""Connect to the server over TLS and initialize the session.

		Fill in missing server and gateway addresses in config using DNS
		and the local routing table.
		"""
		self.config = config
		self.cleanup = ExitStack()
		self.stopped = threading.Event()
		self.sm = state.StateMachine()
		self.tun_thread = None
		self.tls_thread = None
		hostname = config["SERVER_HOSTNAME"]
		if not config.get("SERVER_IP"):
			config["SERVER_IP"] = socket.gethostbyname(hostname)
		if not config.get("DEFAULT_GW"):
			config["DEFAULT_GW"] = get_default_gateway()
		if not config["DEFAULT_GW"]:
			raise ValueError("Could not determine the default gateway")

		self.default_gw = str(IPv4Address(config["DEFAULT_GW"]))
		self.dns_server = str(IPv4Address(config["DNS_SERVER"]))
		self.server_ip = str(IPv4Address(config["SERVER_IP"]))
		self.ctx = ssl.create_default_context()
		if config.get("CA_CERTIFICATE"):
			self.ctx.load_verify_locations(config["CA_CERTIFICATE"])
		with socket.create_connection((self.server_ip, config["SERVER_PORT"]), timeout=10) as sock:
			self.secure_socket = self.ctx.wrap_socket(sock, server_hostname=hostname)
		self.cleanup.callback(self._close_tls)
		self.reader = packet.PacketReader(self.secure_socket, config["BUFFER_SIZE"])
		self.sm.connected()

	def _close_tls(self):
		"""Wake a worker blocked on the socket before closing the connection."""
		with suppress(OSError):
			self.secure_socket.shutdown(socket.SHUT_RDWR)
		self.secure_socket.close()

	def write_to_tun(self, payload):
		"""Write a nonempty frame from the server to the local TUN device."""
		if not payload:
			return;
		self.tun.write(bytes(payload))

	def write_to_secure_socket(self, payload):
		"""Wrap a TUN frame in a data packet and send it to the server."""
		if not payload:
			return;
		userdata = packet.DataPacket();
		userdata.set_payload(payload);
		self.secure_socket.sendall(userdata.get_buffer())
		self.data_timeout = time() + self.config["DATA_TIMEOUT"]

	def read_from_secure_socket(self):
		"""Read one data packet and return its encapsulated TUN frame."""
		userdata = packet.DataPacket(self.reader.read())
		if userdata.get_type() != packet.PACKET_TYPE_DATA:
			raise ValueError("Expected a data packet")
		self.data_timeout = time() + self.config["DATA_TIMEOUT"]
		return userdata.get_payload()

	def read_from_tun(self):
		"""Return a TUN frame including its four-byte packet information header."""
		buf = bytearray(self.tun.read(self.tun_mtu));
		return buf;

	def tun_loop(self):
		"""Forward frames from the TLS connection to the local TUN device."""
		self._forward(self.read_from_secure_socket, self.write_to_tun)

	def tls_loop(self):
		"""Forward frames from the local TUN device to the TLS connection."""
		self._forward(self.read_from_tun, self.write_to_secure_socket)

	def _forward(self, read, write):
		"""Signal the main thread to perform cleanup if either worker fails."""
		try:
			while not self.stopped.is_set():
				write(read())
		except Exception:
			if not self.stopped.is_set():
				logging.exception("VPN forwarding stopped")
				self.sm.stalled()
				self.stopped.set()

	def status_loop(self):
		"""Report the session state and worker status on the loopback interface."""
		s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
		s.bind(("127.0.0.1", 9004))
		s.listen(5)
		while True:
			reading = True
			conn, addr = s.accept()
			while reading:
				command = conn.recv(100);
				command=command.decode("ASCII").strip()
				if command == "status":
					conn.sendall("Status: \n".encode("ASCII"))
					conn.sendall(("State: %s \n" % (str(self.sm))).encode("ASCII"))
					conn.sendall(("TUN thread: %s \n" % (bool(self.tun_thread and self.tun_thread.is_alive()))).encode("ASCII"))
					conn.sendall(("TLS thread: %s \n" % (bool(self.tls_thread and self.tls_thread.is_alive()))).encode("ASCII"))
					logging.critical("State: %s \n" % (str(self.sm)))
					print("State: %s \n" % (str(self.sm)))
				elif command.strip() == "exit" or command.strip() == "":
					conn.close();
					reading = False;
		s.close()

	def _authenticate(self):
		"""Send credentials and wait for an explicit acknowledgement."""
		request = packet.AuthenticationPacket()
		request.set_username(self.config["USERNAME"].encode("ascii"))
		request.set_password(self.config["PASSWORD"].encode("ascii"))
		peer = f"{self.server_ip}:{self.config['SERVER_PORT']}"
		size = packet.Packet.get_header_length()
		try:
			self.secure_socket.sendall(request.get_buffer())
			self.sm.waiting_for_authentication()
			# ACK and NACK have no body. An HTTP response would otherwise make
			# the packet reader wait for 0x5450 bytes based on the letters 'TP'.
			reply = self.reader.read_exactly(size)
		except (EOFError, ConnectionError, ssl.SSLEOFError) as error:
			raise AuthenticationError(
				f"TLS connection to {peer} closed during VPN authentication "
				f"({len(self.reader.buffer)} of {size} reply bytes received). "
				"Check the VPN server logs and verify the server address and port."
			) from error
		except socket.timeout as error:
			raise AuthenticationError(f"VPN authentication timed out with {peer}") from error
		if reply == b"HTTP":
			raise AuthenticationError(
				f"Received an HTTP response from {peer}. Check that the address and port "
				"connect to the VPN server."
			)
		if reply == packet.NegativeAcknowledgementPacket().get_buffer():
			raise AuthenticationError(f"VPN server {peer} rejected the login. Check the credentials.")
		if reply != packet.AcknowledgementPacket().get_buffer():
			raise AuthenticationError(f"Unexpected VPN authentication reply from {peer}")
		self.sm.authenticated()

	def _configure(self):
		"""Validate the entire configuration before changing the host network."""
		settings = packet.ConfigurationPacket(self.reader.read())
		if settings.get_type() != packet.PACKET_TYPE_CONFIGURATION:
			raise ValueError("Expected a configuration packet")
		address = settings.get_ipv4_address()
		netmask = settings.get_netmask()
		mtu = settings.get_mtu()
		if not address or not netmask or not mtu or len(mtu) != packet.MTU.size:
			raise ValueError("Incomplete tunnel configuration")
		address = IPv4Address(address.decode("ascii"))
		mask = IPv4Address(netmask.decode("ascii"))
		network = IPv4Network((address, str(mask)), strict=False)
		if network.netmask != mask or address in (network.network_address, network.broadcast_address):
			raise ValueError("Invalid tunnel address or netmask")
		self.tun_mtu, = packet.MTU.unpack(mtu)
		# The packet body includes an attribute header and the TUN packet info.
		max_mtu = 65535 - packet.ATTR_VALUE_FIELD_OFFSET - tun.PSEUDO_HEADER_SIZE
		if not 68 <= self.tun_mtu <= max_mtu:
			# Older servers sent native-endian uint32 values. Valid MTUs fit
			# in 16 bits, so only one byte order can yield a valid value.
			legacy_mtu = int.from_bytes(mtu, "little")
			if not 68 <= legacy_mtu <= max_mtu:
				raise ValueError(f"Invalid tunnel MTU {self.tun_mtu} (expected 68 to {max_mtu})")
			self.tun_mtu = legacy_mtu
			logging.warning("Using legacy little-endian MTU %d. Upgrade the VPN server.", legacy_mtu)

		interface = self.config["TUN_NAME"]
		routes = routing.Routing(self.cleanup)
		routes.configure_tunnel_route(self.server_ip, self.default_gw)
		self.tun = tun.Tun(interface, str(address), str(network.netmask), self.tun_mtu)
		self.cleanup.callback(self.tun.close)
		routes.configure_default_route(interface)
		dns.DNS(self.cleanup).configure_dns(self.dns_server)
		forwarding = nat.NAT(self.cleanup)
		forwarding.enable_forwarding()
		forwarding.masquerade_tun_interface(interface)
		self.sm.configured()

	def loop(self):
		"""Authenticate, configure the gateway and monitor both forwarding workers."""
		try:
			self._authenticate()
			self._configure()
			self.secure_socket.settimeout(None)
			self.data_timeout = time() + self.config["DATA_TIMEOUT"]
			self.tun_thread = threading.Thread(target=self.tun_loop, daemon=True)
			self.tls_thread = threading.Thread(target=self.tls_loop, daemon=True)
			self.sm.running()
			self.tun_thread.start()
			if not self.stopped.is_set():
				self.tls_thread.start()
			while not self.stopped.wait(10):
				if self.data_timeout <= time():
					logging.warning("Tunnel timed out")
					break
		finally:
			self.exit_handler()

	def exit_handler(self):
		"""Stop workers and undo only this client's successful changes, once."""
		self.stopped.set()
		self.sm.stalled()
		self.cleanup.close()


if __name__ == "__main__":
	from config import config

	logging.basicConfig(
		level=logging.DEBUG,
		format="%(asctime)s [%(levelname)s] %(message)s",
		handlers=[RotatingFileHandler("vpn.log")],
	)
	client = Client(config)
	threading.Thread(target=client.status_loop, daemon=True).start()
	try:
		client.loop()
	except AuthenticationError as error:
		logging.error("%s", error)
		sys.exit(str(error))
