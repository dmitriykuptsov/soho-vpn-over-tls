"""Configure the DNS resolver on the Linux VPN gateway."""

from os import system


class DNS():
	"""Manage the system resolver configuration."""

	def __init__(self):
		"""Create a resolver configuration helper."""
		pass

	def configure_dns(self, dns_server):
		"""Replace /etc/resolv.conf with a single nameserver entry."""
		system("echo nameserver %s > /etc/resolv.conf" % (dns_server));
