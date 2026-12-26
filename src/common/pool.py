"""Allocate IPv4 addresses for VPN sessions on a single subnet."""

import sys
import os
sys.path.append(os.getcwd())

from common import utils


class IpPool():
	"""Lease addresses from the tunnel subnet in ascending order.

	The gateway is reserved when the pool is created. Callers sharing a pool
	across threads must synchronize lease and release operations.

	For example, a pool with gateway 192.168.0.1 and netmask 255.255.255.0
	leases 192.168.0.2 first.
	"""

	def __init__(self, gateway_ip, netmask):
		"""Derive the address range from the gateway and netmask."""
		self.counter = 1;
		self.gateway_ip = gateway_ip
		self.max_hosts = (0xFFFFFFFF ^ utils.Utils.ip_to_int(netmask)) - 1;
		print(self.max_hosts)
		self.network_part = utils.Utils.ip_to_int(gateway_ip) & utils.Utils.ip_to_int(netmask);
		if (utils.Utils.ip_to_int("255.255.255.255") ^ utils.Utils.ip_to_int(netmask)) == 0x0:
			raise Exception("Netmask cannot be 255.255.255.255");
		self.pool = [gateway_ip];

	def lease_ip(self):
		"""Reserve and return the first free IPv4 address, or None if exhausted."""
		self.counter = 1;
		next_ip = self.network_part + self.counter;
		while self.counter <= self.max_hosts:
			self.counter += 1;
			if not utils.Utils.int_to_ip(next_ip) in self.pool:
				self.pool.append(utils.Utils.int_to_ip(next_ip));
				print(utils.Utils.int_to_ip(next_ip))
				return utils.Utils.int_to_ip(next_ip);
			next_ip = self.network_part + self.counter;
		return None;

	def release_ip(self, ip):
		"""Make a leased address available again if it is in the pool."""
		self.counter = 1;
		if ip in self.pool:
			self.pool.remove(ip);
