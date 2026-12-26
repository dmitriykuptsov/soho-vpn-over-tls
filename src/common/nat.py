"""Manage the IPv4 forwarding and masquerading required by the VPN."""

import subprocess


class NAT:
	"""Register cleanup only for settings changed by this session."""

	def __init__(self, cleanup):
		"""Use the session's cleanup stack for forwarding and NAT changes."""
		self.cleanup = cleanup

	def enable_forwarding(self):
		"""Preserve forwarding if it was already enabled."""
		key = "net.ipv4.ip_forward"
		value = subprocess.run(["sysctl", "-n", key], check=True, stdout=subprocess.PIPE).stdout.strip()
		if value == b"1":
			return
		if value != b"0":
			raise ValueError("Unexpected IPv4 forwarding setting")
		subprocess.run(["sysctl", "-w", key + "=1"], check=True)
		self.cleanup.callback(subprocess.run, ["sysctl", "-w", key + "=0"], check=True)

	def masquerade_tun_interface(self, interface, subnet=None):
		"""Masquerade client traffic entering TUN or server traffic leaving the VPN."""
		match = ["-o", interface] if subnet is None else ["-s", str(subnet), "!", "-o", interface]
		cmd = ["iptables", "-t", "nat"]
		rule = ["POSTROUTING", *match, "-j", "MASQUERADE"]
		existing = subprocess.run([*cmd, "-C", *rule])
		if existing.returncode == 0:
			return
		if existing.returncode != 1:
			existing.check_returncode()
		subprocess.run([*cmd, "-A", *rule], check=True)
		self.cleanup.callback(subprocess.run, [*cmd, "-D", *rule], check=True)
