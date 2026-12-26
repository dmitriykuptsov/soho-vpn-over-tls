"""Manage IPv4 forwarding and masquerading on the VPN host."""

from os import system


class NAT():
	"""Control host-wide forwarding and IPv4 source address translation."""

	def __init__(self):
		"""Create a helper for the host forwarding and NAT settings."""
		pass

	def enable_forwarding(self):
		"""Enable IPv4 forwarding between network interfaces."""
		system("sysctl -w net.ipv4.ip_forward=1");

	def masquerade_tun_interface(self):
		"""Append a masquerading rule for traffic leaving any non-loopback interface."""
		system("iptables -t nat -A POSTROUTING ! -o lo -j MASQUERADE");

	def disable_forwarding(self):
		"""Disable IPv4 forwarding between network interfaces."""
		system("sysctl -w net.ipv4.ip_forward=0");

	def disable_masquerade_tun_interface(self):
		"""Remove one matching masquerading rule from the POSTROUTING chain."""
		system("iptables -t nat -D POSTROUTING ! -o lo -j MASQUERADE");
