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

"""Accept VPN clients over TLS and route IPv4 traffic through a shared TUN device."""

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
import sys
import threading
from contextlib import ExitStack, suppress
from ipaddress import IPv4Network, IPv4Address
from queue import Queue, Full
from time import time

sys.path.append(os.getcwd())
from common import database, nat, packet, pool, state, tun


def endpoints(frame):
	"""Return the source and destination IPv4 addresses of a Linux TUN frame.

	Expect the four-byte packet information header. Return (None, None)
	if the frame is incomplete, has invalid lengths or does not carry IPv4.
	"""
	n = tun.PSEUDO_HEADER_SIZE
	if len(frame) < n + 20 or frame[2:4] != b"\x08\x00" or frame[n] >> 4 != 4:
		return None, None
	size = int.from_bytes(frame[n+2:n+4], "big")
	if size != len(frame) - n or not 20 <= (frame[n] & 15) * 4 <= size:
		return None, None
	return socket.inet_ntoa(frame[n+12:n+16]), socket.inet_ntoa(frame[n+16:n+20])


class Server():
	"""Share a TUN device and an IPv4 address pool across TLS sessions."""

	def __init__(self, config, database):
		"""Set up the TLS listener, TUN device, address pool and forwarding rules."""
		self.database = database
		self.config = config
		self.ip_pool = pool.IpPool(config["TUN_ADDRESS"], config["TUN_NETMASK"])
		self.sessions = {}
		self.session_lock = threading.Lock()
		self.subnet = IPv4Network((config["TUN_ADDRESS"], config["TUN_NETMASK"]), strict=False)
		self.tun_mtu = config["TUN_MTU"]
		self.handshakes = threading.BoundedSemaphore(16)
		self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
		self.ctx.minimum_version = ssl.TLSVersion.TLSv1_2
		self.ctx.load_cert_chain(config["CERTIFICATE_CHAIN"], config["PRIVATE_KEY"])
		with ExitStack() as cleanup:
			self.sock = cleanup.enter_context(socket.socket(socket.AF_INET, socket.SOCK_STREAM))
			self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
			self.sock.bind((config["LISTEN_ADDRESS"], config["LISTEN_PORT"]))
			self.sock.listen()
			self.tun = tun.Tun(config["TUN_NAME"], config["TUN_ADDRESS"],
			                   config["TUN_NETMASK"], self.tun_mtu)
			cleanup.callback(self.tun.close)
			forwarding = nat.NAT(cleanup)
			forwarding.enable_forwarding()
			forwarding.masquerade_tun_interface(config["TUN_NAME"], self.subnet)
			self.cleanup = cleanup.pop_all()

	def dispatch(self):
		"""Queue each TUN frame for the session that owns its destination IP.

		Drop frames without a running destination session or with a full
		destination queue so that a slow client cannot stall other clients.
		"""
		while True:
			frame = self.tun.read(self.tun_mtu)
			_, dst = endpoints(frame)
			with self.session_lock:
				conn = self.sessions.get(dst)
				if conn is not None and conn.sm.is_running():
					with suppress(Full):
						conn.outgoing.put_nowait(frame)

	def _serve_client(self, sock):
		"""Bound the handshake time and release its slot before serving the session."""
		try:
			sock.settimeout(10)
			secure = self.ctx.wrap_socket(sock, server_side=True)
		except OSError as error:
			logging.warning("TLS handshake failed: %s", error)
			return
		finally:
			self.handshakes.release()
			sock.close()  # A successful wrap transfers the descriptor to secure.
		with secure:
			secure.settimeout(120)
			logging.info("TLS handshake complete, waiting for VPN authentication")
			Connection(secure, self.database, self).loop()

	def loop(self):
		"""Accept TCP connections and perform TLS handshakes in bounded workers."""
		threading.Thread(target=self.dispatch, daemon=True).start()
		while True:
			try:
				sock, _ = self.sock.accept()
			except ConnectionAbortedError:
				continue
			if not self.handshakes.acquire(blocking=False):
				sock.close()
				continue
			try:
				threading.Thread(target=self._serve_client, args=(sock,), daemon=True).start()
			except Exception:
				self.handshakes.release()
				sock.close()
				logging.exception("Could not start TLS worker")

	def exit_handler(self):
		"""Undo the server's network changes and close its devices."""
		self.cleanup.close()


class Connection():
	"""Manage authentication, address leasing and forwarding for one VPN client."""

	def __init__(self, socket, database, server):
		"""Initialize the session and its outgoing queue for an accepted TLS socket."""
		config = server.config
		self.reader = packet.PacketReader(socket, config["BUFFER_SIZE"])
		self.client_socket = socket
		self.database = database
		self.server = server
		self.client_ip = None
		self.outgoing = Queue(maxsize=128)
		self.ingress_lock = threading.Lock()
		self.finished = threading.Event()

		self.tun_address = config["TUN_ADDRESS"];
		self.tun_netmask = config["TUN_NETMASK"];
		self.tun_mtu = config["TUN_MTU"];
		self.salt = config["SALT"];

		self.data_timeout = time() + config["DATA_TIMEOUT"];

		self.tun = server.tun

		self.sm = state.StateMachine();

		self.sm.connected();

	def write_to_tun(self, payload):
		"""Forward IPv4 frames only if their source matches the client lease.

		Within the tunnel subnet, allow traffic only to the server gateway.
		"""
		if not payload:
			return;
		frame = bytes(payload)
		src, dst = endpoints(frame)
		if src is None or (dst != self.tun_address and IPv4Address(dst) in self.server.subnet):
			return
		with self.ingress_lock:
			if src == self.client_ip:
				self.tun.write(frame)

	def write_to_secure_socket(self, payload):
		"""Wrap a TUN frame in a data packet and send it to the client."""
		if not payload:
			return;
		userdata = packet.DataPacket();
		userdata.set_payload(payload);
		self.client_socket.sendall(userdata.get_buffer())

	def read_from_secure_socket(self):
		"""Read one client data packet and preserve its original type for validation."""
		userdata = packet.DataPacket(self.reader.read())
		if userdata.get_type() != packet.PACKET_TYPE_DATA:
			raise ValueError("Expected a data packet")
		self.data_timeout = time() + self.server.config["DATA_TIMEOUT"]
		return userdata.get_payload()

	def finish(self):
		"""Stop forwarding, release the session lease and close the TLS socket.

		Check ownership before releasing the address so repeated cleanup
		cannot remove another session that has since acquired it.
		"""
		with self.ingress_lock, self.server.session_lock:
			if self.finished.is_set():
				return
			self.sm.unknown()
			self.finished.set()
			if self.server.sessions.get(self.client_ip) is self:
				del self.server.sessions[self.client_ip]
				self.server.ip_pool.release_ip(self.client_ip)
			self.client_ip = None
		with suppress(Full):
			self.outgoing.put_nowait(None)
		with suppress(OSError):
			self.client_socket.shutdown(socket.SHUT_RDWR)
		self.client_socket.close()

	def tun_loop(self):
		"""Read client packets from TLS and forward accepted frames to TUN."""
		while not self.sm.is_unknown():
			try:
				self.write_to_tun(self.read_from_secure_socket());
			except Exception:
				self.finish()
				break

	def tls_loop(self):
		"""Send frames queued by the TUN dispatcher to this client over TLS."""
		while not self.sm.is_unknown():
			try:
				self.write_to_secure_socket(self.outgoing.get())
			except Exception:
				self.finish()
				break

	def _authenticate(self):
		"""Check the received packet type before inspecting credentials."""
		request = packet.AuthenticationPacket(self.reader.read())
		if request.get_type() != packet.PACKET_TYPE_AUTHENTICATION:
			return False
		try:
			username, password = request.get_username(), request.get_password()
		except ValueError:
			# A complete login packet with invalid attributes still needs a NACK.
			return False
		if not username or not password or not username.isascii() or not password.isascii():
			return False
		try:
			return self.database.is_authentic(username, password, self.salt)
		except KeyError:
			return False

	def _configure(self):
		"""Reserve a tunnel address and send its configuration in network byte order."""
		with self.server.session_lock:
			self.client_ip = self.server.ip_pool.lease_ip()
			if self.client_ip is None:
				raise RuntimeError("Tunnel address pool exhausted")
			self.server.sessions[self.client_ip] = self
		settings = packet.ConfigurationPacket()
		settings.set_netmask(self.tun_netmask.encode("ascii"))
		settings.set_default_gw(self.tun_address.encode("ascii"))
		settings.set_ipv4_address(self.client_ip.encode("ascii"))
		settings.set_mtu(packet.MTU.pack(self.tun_mtu))
		self.client_socket.sendall(settings.get_buffer())
		self.sm.configured()

	def loop(self):
		"""Authenticate, configure and run one session, releasing its lease on failure."""
		try:
			if not self._authenticate():
				logging.warning("VPN authentication rejected")
				self.client_socket.sendall(packet.NegativeAcknowledgementPacket().get_buffer())
				return
			self.sm.authenticated()
			self.client_socket.sendall(packet.AcknowledgementPacket().get_buffer())
			logging.info("VPN authentication accepted")
			self._configure()
			self.tun_thread = threading.Thread(target=self.tun_loop, daemon=True)
			self.tls_thread = threading.Thread(target=self.tls_loop, daemon=True)
			self.sm.running()
			self.tun_thread.start()
			if not self.finished.is_set():
				self.tls_thread.start()
			while not self.finished.wait(10):
				if self.data_timeout <= time():
					break
		except (EOFError, OSError, ValueError, RuntimeError) as error:
			logging.warning("VPN session ended: %s", error)
		finally:
			self.finish()


if __name__ == "__main__":
	from config import config

	logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(threadName)s %(message)s")
	server = Server(config, database.FileDatabase("./server/database.dat"))
	try:
		server.loop()
	finally:
		server.exit_handler()
