"""Route IPv4 traffic through the VPN without replacing the host default route."""

import subprocess
from ipaddress import IPv4Address


class Routing:
	"""Track routes added by this session on its cleanup stack."""

	def __init__(self, cleanup):
		"""Use the session's cleanup stack to remove temporary routes."""
		self.cleanup = cleanup

	def _add(self, *route):
		"""Register the inverse operation only after ip accepts the route."""
		subprocess.run(["ip", "-4", "route", "add", *route], check=True)
		self.cleanup.callback(subprocess.run, ["ip", "-4", "route", "del", *route], check=True)

	def configure_tunnel_route(self, server_ip, default_gw):
		"""Keep the TLS connection on the original gateway before redirecting traffic."""
		host = str(IPv4Address(server_ip)) + "/32"
		gateway = str(IPv4Address(default_gw))
		existing = subprocess.run(
			["ip", "-4", "route", "show", "exact", host], stdout=subprocess.PIPE, check=True
		)
		if not existing.stdout.strip():
			self._add(host, "via", gateway)

	def configure_default_route(self, interface):
		"""Cover IPv4 with two more-specific routes, preserving the original default."""
		for prefix in ("0.0.0.0/1", "128.0.0.0/1"):
			self._add(prefix, "dev", interface)
